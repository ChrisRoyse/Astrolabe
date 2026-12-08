"""A minimal OpenAI-compatible chat endpoint for one diffusion or flow language model.

These models ship their own generation code and no server. AskBench only needs
POST /v1/chat/completions with `messages` and `max_tokens`, so that is all this serves, one
request at a time, on localhost. Each answer carries how long it took and how many tokens it
produced, so tokens per second is measured, not quoted.

  python serve.py <family> <hugging face repository> [port=9940]

Families (each follows the usage section of its model card):
  sigma   nvidia/Nemotron-Labs-Sigma-*   continuous diffusion, block-parallel, 8,192-token context
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import torch
from transformers import AutoModel, AutoTokenizer

FAMILY, REPO = sys.argv[1], sys.argv[2]
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 9940
CONTEXT = {"sigma": 8192}[FAMILY]

tok = AutoTokenizer.from_pretrained(REPO, trust_remote_code=True)
model = AutoModel.from_pretrained(REPO, trust_remote_code=True).cuda().to(torch.bfloat16).eval()
print("loaded", REPO, "VRAM MiB", torch.cuda.max_memory_allocated() // 2**20, flush=True)


def generate(messages, max_new):
    if FAMILY == "sigma":
        prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        ids = tok(prompt, return_tensors="pt").input_ids.cuda()
        room = CONTEXT - ids.shape[1] - 8
        if room < 32:
            return None, ids.shape[1], 0
        out, _nfe = model.generate(ids, max_new_tokens=min(max_new, room), sampler="ddim", time_schedule="log_snr", steps=32, block_length=32, guidance_scale=3.0, score_temp=0.3)
        new = out[0, ids.shape[1]:]
        return tok.decode(new, skip_special_tokens=True), ids.shape[1], int(new.shape[0])
    raise SystemExit(f"no such family: {FAMILY}")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        t = time.time()
        torch.cuda.reset_peak_memory_stats()
        try:
            with torch.inference_mode():
                text, n_in, n_out = generate(body.get("messages", []), int(body.get("max_tokens", 512)))
            err = None if text is not None else f"the prompt is {n_in} tokens; the model's context is {CONTEXT}"
        except Exception as e:  # said to the caller as it is; never a silent empty answer
            text, n_in, n_out, err = None, 0, 0, f"{type(e).__name__}: {e}"
        secs = time.time() - t
        if err:
            out, code = {"error": {"message": err}}, 400
        else:
            out, code = {"model": REPO, "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": n_in, "completion_tokens": n_out, "seconds": round(secs, 3), "tokens_per_second": round(n_out / secs, 1) if secs else 0,
                                   "peak_vram_mib": torch.cuda.max_memory_allocated() // 2**20}}, 200
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


print("serving on", PORT, flush=True)
HTTPServer(("127.0.0.1", PORT), H).serve_forever()
