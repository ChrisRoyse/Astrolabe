"""A minimal OpenAI-compatible chat endpoint for one diffusion or flow language model.

These models ship their own generation code and no server. AskBench only needs
POST /v1/chat/completions with `messages` and `max_tokens`, so that is all this serves, one
request at a time, on localhost. Each answer carries how long it took and how many tokens it
produced, so tokens per second is measured, not quoted.

  python serve.py <family> <hugging face repository> [port=9940]

Families (each follows the usage section of its model card):
  sigma   nvidia/Nemotron-Labs-Sigma-*   continuous diffusion, block-parallel, 8,192-token context
  flung   black-forest-labs/flung-8b     flow model, 128-token blocks; `generate_chat` from its card
  dream   Dream-org/Dream-v0-Instruct-7B masked diffusion; `diffusion_generate` from the project's README
  llada   GSAI-ML/LLaDA-8B-Instruct      masked diffusion; the project's low-confidence remasking sampler

`sigma` was written from its card read in full. The other three were checked on 8 Dec 2026 against
the flung generation code, the Dream README and the LLaDA project's generate.py (sampler settings and
context sizes); their first runs are the test of whether the code follows them.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import torch
from transformers import AutoModel, AutoTokenizer

FAMILY, REPO = sys.argv[1], sys.argv[2]
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 9940
# Checked 8 Dec 2026: flung MAX_CONTEXT in its generation code; dream "context length (input+output) ... is 2048"
# in the project README; llada max_sequence_length in config.json.
CONTEXT = {"sigma": 8192, "flung": 16384, "dream": 2048, "llada": 4096}[FAMILY]
STEPS = int(sys.argv[4]) if len(sys.argv) > 4 else {"sigma": 32, "flung": 32, "dream": 256, "llada": 128}[FAMILY]
# The sigma card's few-step table: (classifier-free guidance, score temperature) per step
# budget. A budget the table does not list keeps the 32-step settings, its full-budget recipe.
SIGMA_STEP_TABLE = {4: (2.0, 0.8), 8: (3.0, 0.6), 16: (3.0, 0.4), 32: (3.0, 0.3)}

tok = AutoTokenizer.from_pretrained(REPO, trust_remote_code=True)
model = AutoModel.from_pretrained(REPO, trust_remote_code=True, torch_dtype=torch.bfloat16).cuda().eval()
END_IDS = {i for i in (tok.eos_token_id, tok.convert_tokens_to_ids("<|im_end|>"), tok.convert_tokens_to_ids("</s>")) if isinstance(i, int) and i != tok.unk_token_id}


class _KeepSpecial:
    def decode(self, ids, skip_special_tokens=True):
        return tok.decode(ids, skip_special_tokens=False)


print("loaded", REPO, "VRAM MiB", torch.cuda.max_memory_allocated() // 2**20, flush=True)


def generate(messages, max_new):
    if FAMILY == "sigma":
        prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        ids = tok(prompt, return_tensors="pt").input_ids.cuda()
        room = CONTEXT - ids.shape[1] - 8
        if room < 32:
            return None, ids.shape[1], 0, 0
        guidance, score_temp = SIGMA_STEP_TABLE.get(STEPS, (3.0, 0.3))
        # The model has no token-id end stop, and its stop_strings check decodes with special tokens
        # skipped, so <|im_end|> could never match: it is given a decoder that keeps them, and stops
        # after the 32-token block in which the reply ends.
        out, _nfe = model.generate(ids, max_new_tokens=min(max_new, room), sampler="ddim", time_schedule="log_snr", steps=STEPS, block_length=32, guidance_scale=guidance, score_temp=score_temp,
                                   stop_strings=[tok.eos_token], tokenizer=_KeepSpecial())
        new = out[0, ids.shape[1]:].tolist()
        ends = [i for i, t in enumerate(new) if t in END_IDS]
        reply = new[: ends[0]] if ends else new
        return tok.decode(reply, skip_special_tokens=True), ids.shape[1], len(reply), len(new)
    if FAMILY == "flung":
        n_in = len(tok.apply_chat_template(messages, tokenize=True, add_generation_prompt=True))
        if CONTEXT - n_in < 128:
            return None, n_in, 0, 0
        out = model.generate_chat(messages, tok, steps=STEPS, max_new_tokens=min(max_new, CONTEXT - n_in))
        return out["text"], n_in, len(tok(out["text"]).input_ids), int(out["n_tokens"])
    enc = tok.apply_chat_template(messages, return_tensors="pt", return_dict=True, add_generation_prompt=True)
    ids = enc.input_ids.cuda()
    room = CONTEXT - ids.shape[1]
    if room < 64:
        return None, ids.shape[1], 0, 0
    if FAMILY == "dream":
        out = model.diffusion_generate(ids, attention_mask=enc.attention_mask.cuda(), max_new_tokens=min(max_new, room), steps=STEPS, temperature=0.2, top_p=0.95, alg="entropy", alg_temp=0.0, return_dict_in_generate=True)
        made = out.sequences[0][ids.shape[1]:].tolist()
        text = tok.decode(made).split(tok.eos_token)[0]
        return text, ids.shape[1], len(tok(text).input_ids), len(made)
    if FAMILY == "llada":
        new = llada(ids, max(64, min(max_new, room) // 64 * 64))
        text = tok.decode(new, skip_special_tokens=True)
        return text, ids.shape[1], len(tok(text).input_ids), int(new.shape[0])
    raise SystemExit(f"no such family: {FAMILY}")


def llada(prompt, length, block=64, mask_id=126336):
    """The LLaDA project's sampler at temperature 0: in each block, every step fills the masked
    places the model is surest of. `length` is a multiple of `block`."""
    x = torch.full((1, prompt.shape[1] + length), mask_id, dtype=torch.long, device=prompt.device)
    x[:, : prompt.shape[1]] = prompt
    blocks = length // block
    steps = max(1, STEPS // blocks)
    for b in range(blocks):
        end = prompt.shape[1] + (b + 1) * block
        for i in range(steps):
            masked = x == mask_id
            masked[:, end:] = False
            left = int(masked.sum())
            if not left:
                break
            probs = torch.softmax(model(x).logits.float(), dim=-1)
            conf, guess = probs.max(dim=-1)
            conf = torch.where(masked, conf, torch.full_like(conf, -1.0))
            take = left if i == steps - 1 else max(1, left // (steps - i))
            where = torch.topk(conf[0], take).indices
            x[0, where] = guess[0, where]
    return x[0, prompt.shape[1]:]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        t = time.time()
        torch.cuda.reset_peak_memory_stats()
        try:
            with torch.inference_mode():
                text, n_in, n_out, made = generate(body.get("messages", []), int(body.get("max_tokens", 512)))
            err = None if text is not None else f"the prompt is {n_in} tokens; the model's context is {CONTEXT}"
        except Exception as e:  # said to the caller as it is; never a silent empty answer
            text, n_in, n_out, made, err = None, 0, 0, 0, f"{type(e).__name__}: {e}"
        secs = time.time() - t
        if err:
            out, code = {"error": {"message": err}}, 400
        else:
            out, code = {"model": REPO, "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": n_in, "completion_tokens": n_out, "seconds": round(secs, 3), "tokens_per_second": round(n_out / secs, 1) if secs else 0,
                                   "positions_generated": made, "positions_per_second": round(made / secs, 1) if secs else 0,
                                   "peak_vram_mib": torch.cuda.max_memory_allocated() // 2**20}}, 200
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


print("serving on", PORT, flush=True)
HTTPServer(("127.0.0.1", PORT), H).serve_forever()
