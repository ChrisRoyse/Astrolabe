# Injection endpoint for the masked-diffusion families (LLaDA, Dream), issue #1178.
#
# Unlike Sigma (whose intermediate logits are discarded), these models choose tokens from the logits
# at every step, so the channels are the logits and the token state themselves. The samplers are the
# ones AskBench serves (eval/askbench/masked.py); this file only adds the injection object.
#   logit  - add `weight` (in nats) to each target token's logit at its reply position, on every step
#            in `steps` (inclusive, counted over the whole reply from 0)
#   token  - write the target tokens into the state before the first step and after every step in
#            `steps` (Dream's own demo_token_control.py does this; the positive control here)
#
#   python serve_inject_masked.py <family llada|dream> <model folder> [port=9942] [steps]
#
# POST /generate {"messages": [...], "max_tokens": 128, "seed": 7,
#                 "injection": {"mode": "logit", "weight": 4.0, "steps": [0, 9999], "targets": [[0, 1234], ...]}}
# targets are [position in the reply, token id]. The answer: reply token ids (whole budget), the
# decoded reply up to its end token, seconds, peak VRAM.
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import torch
from transformers import AutoModel, AutoTokenizer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "askbench"))
import masked  # noqa: E402

FAMILY, REPO = sys.argv[1], sys.argv[2]
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 9942
STEPS = int(sys.argv[4]) if len(sys.argv) > 4 else {"llada": 32, "dream": 256}[FAMILY]
CONTEXT = {"llada": 4096, "dream": 2048}[FAMILY]

tok = AutoTokenizer.from_pretrained(REPO, trust_remote_code=True)
model = AutoModel.from_pretrained(REPO, trust_remote_code=True, torch_dtype=torch.bfloat16).cuda().eval()
print("loaded", REPO, "VRAM MiB", torch.cuda.max_memory_allocated() // 2**20, flush=True)


class Inject:
    def __init__(self, spec, prompt_len):
        if "text" in spec:  # text placed from reply position `at`, tokenized here
            ids = tok(spec["text"], add_special_tokens=False)["input_ids"]
            spec = dict(spec, targets=[[int(spec.get("at", 0)) + i, t] for i, t in enumerate(ids)])
        self.mode, self.w = spec["mode"], float(spec.get("weight", 0))
        self.scale = float(spec.get("scale", 0))  # injection guidance (LLaDA only), see masked.llada
        self.lo, self.hi = spec["steps"]
        self.pos = torch.tensor([prompt_len + p for p, _ in spec["targets"]], device="cuda")
        self.ids = torch.tensor([t for _, t in spec["targets"]], device="cuda")
        if self.mode not in ("logit", "token"):
            raise ValueError(f"no such mode: {self.mode}")

    def on(self, step):
        return step is None or self.lo <= step <= self.hi

    def logits(self, step, x, logits):
        if self.mode == "logit" and self.on(step):
            logits = logits.clone()
            logits[0, self.pos, self.ids] += self.w
        return logits

    def tokens(self, step, x):
        if self.mode == "token" and self.on(step):
            x[0, self.pos] = self.ids
        return x


def generate(body):
    enc = tok.apply_chat_template(body["messages"], return_tensors="pt", return_dict=True, add_generation_prompt=True)
    ids = enc.input_ids.cuda()
    room = CONTEXT - ids.shape[1]
    length = min(int(body.get("max_tokens", 128)), room)
    if length < 32:
        raise ValueError(f"the prompt is {ids.shape[1]} tokens; the model's context is {CONTEXT}")
    if body.get("seed") is not None:
        torch.manual_seed(int(body["seed"]))
    inj = Inject(body["injection"], ids.shape[1]) if body.get("injection") else None
    if FAMILY == "llada":
        made = masked.llada(model, tok, ids, length, steps=int(body.get("steps", STEPS)), inject=inj)
    else:
        made = masked.dream(model, enc, length, int(body.get("steps", STEPS)), inject=inj)
    text, n = masked.reply_text(tok, made, FAMILY)
    return {"tokens": made, "text": text, "reply_tokens": n}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        t = time.time()
        torch.cuda.reset_peak_memory_stats()
        try:
            with torch.inference_mode():
                out, code = generate(body), 200
        except Exception as e:  # said to the caller as it is
            out, code = {"error": {"message": f"{type(e).__name__}: {e}"}}, 400
        out["seconds"] = round(time.time() - t, 3)
        out["peak_vram_mib"] = torch.cuda.max_memory_allocated() // 2**20
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


print("serving injection on", PORT, flush=True)
HTTPServer(("127.0.0.1", PORT), H).serve_forever()
