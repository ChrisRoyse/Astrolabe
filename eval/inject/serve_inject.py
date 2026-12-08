# Injection endpoint for the Sigma family: steer the denoising state before the readout.
#
# The model's own generate() runs unmodified. A per-request wrapper around
# _denoise_block applies the injection at every denoising step, through the two
# channels the model code offers (read from modeling_nemotron_labs_sigma.py):
#   state   - blend the guided 16-dim embedding estimate x_guided toward the
#             embedding of target tokens (the channel that drives the transition)
#   z       - blend the noisy block state z toward those embeddings, in place
#   readout - raise the target's logits above the rest at the final step only
#             (the positive control: the argmax readout then returns the target)
# No model file is touched; the wrapper is removed after every request.
#
#   python serve_inject.py <hugging face folder> [port=9941]
#
# POST /generate {"messages": [...], "max_tokens": 32, "steps": 32, "seed": 7,
#                 "injection": {"mode": "state", "weight": 0.7,
#                               "blocks": [{"block": 0, "steps": [24, 31],
#                                           "targets": [[3, 126081], [4, 200]]}]}}
# targets are [position within the block, token id]. steps is the inclusive range
# of denoising steps the injection applies to. The answer carries the generated
# token ids, the decoded text, and the same measured numbers serve.py reports.
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import torch
from transformers import AutoModel, AutoTokenizer

REPO = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9941
CONTEXT = 8192
BLOCK = 32

tok = AutoTokenizer.from_pretrained(REPO, trust_remote_code=True)
model = AutoModel.from_pretrained(REPO, trust_remote_code=True, torch_dtype=torch.bfloat16).cuda().eval()
EMB = model.replaid_embedding_matrix().float()
print("loaded", REPO, "VRAM MiB", torch.cuda.max_memory_allocated() // 2**20, flush=True)


class Spec:
    """One request's injection, decoded from the body and checked before use."""

    def __init__(self, body, vocab):
        self.mode = body.get("mode", "state")
        if self.mode not in ("state", "z", "readout"):
            raise ValueError(f"mode must be state, z or readout; got {self.mode!r}")
        self.weight = float(body.get("weight", 0.7))
        if not 0.0 < self.weight <= 1.0:
            raise ValueError(f"weight must be in (0, 1]; got {self.weight}")
        self.blocks = {}
        for b in body.get("blocks", []):
            block = int(b["block"])
            lo, hi = (int(x) for x in b.get("steps", [0, 1 << 30]))
            if lo > hi:
                raise ValueError(f"block {block}: steps range [{lo}, {hi}] is empty")
            targets = [(int(p), int(t)) for p, t in b.get("targets", [])]
            for p, t in targets:
                if not 0 <= p < BLOCK:
                    raise ValueError(f"position {p} is outside the {BLOCK}-token block")
                if not 0 <= t < vocab:
                    raise ValueError(f"token id {t} is outside the vocabulary")
            self.blocks[block] = (lo, hi, targets)
        if not self.blocks:
            raise ValueError("no blocks to inject into")

    def summary(self):
        return {"mode": self.mode, "weight": self.weight,
                "blocks": {str(b): {"steps": [v[0], v[1]], "targets": [list(t) for t in v[2]]}
                           for b, v in sorted(self.blocks.items())}}


def make_hook(spec, steps):
    """Wraps model._denoise_block; the closure counts calls to find block and step.

    generate() evaluates _denoise_block steps+1 times per block (the last call is
    the readout), so block = call // (steps+1) and step = call % (steps+1).
    """
    state = {"call": 0}
    original = model._denoise_block

    def hooked(z, gamma_t, cache, key_valid, block_position_ids, embedding_matrix, x_selfcond, guidance_scale):
        logits, x_guided, cond_mean, nfe = original(z, gamma_t, cache, key_valid, block_position_ids,
                                                    embedding_matrix, x_selfcond, guidance_scale)
        call = state["call"]
        state["call"] += 1
        block, step = call // (steps + 1), call % (steps + 1)
        entry = spec.blocks.get(block)
        if entry is None:
            return logits, x_guided, cond_mean, nfe
        lo, hi, targets = entry
        if not (lo <= step <= hi):
            return logits, x_guided, cond_mean, nfe
        if spec.mode == "readout":
            # Only the final step's logits are read out, so forcing happens there.
            if step != steps:
                return logits, x_guided, cond_mean, nfe
            for pos, t in targets:
                logits[:, pos, t] = logits[:, pos, :].max() + 100.0
            return logits, x_guided, cond_mean, nfe
        if spec.mode == "state":
            if x_guided is None:
                raise RuntimeError("x_guided is None; state steering needs guidance_scale != 1.0")
            for pos, t in targets:
                est = x_guided[:, pos, :]
                x_guided[:, pos, :] = (1.0 - spec.weight) * est + spec.weight * EMB[t].to(est.device, est.dtype)
        else:  # z: in place; the caller's transition reads the same tensor next
            for pos, t in targets:
                z[:, pos, :] = (1.0 - spec.weight) * z[:, pos, :].to(z.dtype) + spec.weight * EMB[t].to(z.dtype)
        return logits, x_guided, cond_mean, nfe

    return hooked


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        if self.path != "/generate":
            self._send(404, {"error": {"message": "POST /generate only"}})
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        t = time.time()
        torch.cuda.reset_peak_memory_stats()
        gen = None
        hooked = None
        ids = None
        err = None
        new = None
        text = None
        nfe = 0
        spec_summary = None
        try:
            messages = body.get("messages", [])
            prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)
            ids = tok(prompt, return_tensors="pt").input_ids.cuda()
            max_new = int(body.get("max_tokens", BLOCK))
            steps = int(body.get("steps", 32))
            if ids.shape[1] + max_new + 8 > CONTEXT:
                raise ValueError(f"the prompt is {ids.shape[1]} tokens; with {max_new} new tokens the context is over {CONTEXT}")
            if "injection" in body:
                spec = Spec(body["injection"], EMB.shape[0])
                spec_summary = spec.summary()
                hooked = make_hook(spec, steps)
                model._denoise_block = hooked
            seed = body.get("seed")
            if seed is not None:
                gen = torch.Generator(device=ids.device).manual_seed(int(seed))
            with torch.inference_mode():
                out, nfe = model.generate(ids, max_new_tokens=max_new, sampler="ddim", time_schedule="log_snr",
                                          steps=steps, block_length=BLOCK, guidance_scale=3.0, score_temp=0.3,
                                          generator=gen)
                new = out[0, ids.shape[1]:]
                text = tok.decode(new, skip_special_tokens=True)
        except Exception as e:  # said to the caller as it is; never a silent empty answer
            err = f"{type(e).__name__}: {e}"
        finally:
            if hooked is not None:
                try:
                    del model._denoise_block  # the instance attribute shadows the class method
                except AttributeError:
                    pass
        secs = time.time() - t
        if err:
            self._send(400, {"error": {"message": err}})
        else:
            self._send(200, {"model": REPO, "prompt_tokens": int(ids.shape[1]), "completion_tokens": int(new.shape[0]),
                             "tokens": [int(x) for x in new], "text": text, "nfe": int(nfe),
                             "injection": spec_summary, "seed": body.get("seed"),
                             "seconds": round(secs, 3), "tokens_per_second": round(new.shape[0] / secs, 1) if secs else 0,
                             "peak_vram_mib": torch.cuda.max_memory_allocated() // 2**20})

    def _send(self, code, out):
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


print("serving injection on", PORT, flush=True)
HTTPServer(("127.0.0.1", PORT), H).serve_forever()
