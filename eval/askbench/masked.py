"""Samplers for the two masked-diffusion families (LLaDA, Dream), shared by serve.py (AskBench)
and eval/inject/serve_inject_masked.py (injection), so both measure the same sampling code.

Each takes an optional `inject` object with two methods, called at every denoising step:
  logits(step, x, logits) -> logits   change what the model predicts before tokens are chosen
  tokens(step, x) -> x                change the token state after a step (step None = before the first)
`step` counts denoising steps over the whole reply, from 0.

LLaDA follows the project's generate.py (github.com/ML-GSAI/LLaDA, read 8 Dec 2026): temperature 0,
low-confidence remasking, semi-autoregressive blocks of 32 with the masked count spread evenly over
the steps of a block (`steps` per block; 32 means one token per step, the project's own setting for
block 32 with gen_length = steps). One change for serving: generation stops after the block in which
an end token is committed; the project fills the whole budget, and every place after an end token
holds an end token, so the reply text is unchanged.

Dream follows the project's README (github.com/HKUNLP/Dream): `diffusion_generate` with temperature
0.2, top_p 0.95, alg entropy, and its own two hook functions.
"""
import torch

LLADA_MASK = 126336


def llada(model, tok, prompt, length, steps=32, block=32, inject=None):
    """Returns the reply token ids (up to and including the block where the reply ends)."""
    ends = {i for i in (tok.convert_tokens_to_ids("<|eot_id|>"), tok.convert_tokens_to_ids("<|endoftext|>"), tok.eos_token_id) if isinstance(i, int)}
    p = prompt.shape[1]
    length = max(block, length // block * block)
    x = torch.full((1, p + length), LLADA_MASK, dtype=torch.long, device=prompt.device)
    x[:, :p] = prompt
    if inject:
        x = inject.tokens(None, x)
    step = 0
    for b in range(length // block):
        lo, hi = p + b * block, p + (b + 1) * block
        n_masked = int((x[:, lo:hi] == LLADA_MASK).sum())
        per = [n_masked // steps + (1 if i < n_masked % steps else 0) for i in range(steps)]
        for i in range(steps):
            masked = x == LLADA_MASK
            masked[:, hi:] = False
            if not int(masked.sum()):
                break
            logits = model(x).logits
            if inject:
                logits = inject.logits(step, x, logits)
                # Injection guidance: the same step with the injected places masked again, and the
                # prediction pushed along (with - without) by `scale`, as classifier-free guidance
                # does with a prompt. scale 0 is plain injection.
                scale = getattr(inject, "scale", 0.0)
                if scale:
                    bare = x.clone()
                    bare[0, inject.pos] = LLADA_MASK
                    without = model(bare).logits[:, lo:hi]
                    logits = logits[:, lo:hi]
                    logits = without + (1.0 + scale) * (logits - without)
                    lo_off = 0
                else:
                    lo_off = lo
            else:
                lo_off = lo
            # Only the current block can be unmasked (masked[:, hi:] is False and earlier blocks are
            # done), so the float softmax runs on the block alone: on a 2,700-token AskBench prompt
            # the whole-sequence softmax needed 1.4 GB and ran the shared GPU out of memory (#1175).
            probs = torch.softmax(logits[:, lo_off:lo_off + (hi - lo)].float(), dim=-1)
            conf, guess = probs.max(dim=-1)
            conf = torch.where(masked[:, lo:hi], conf, torch.full_like(conf, -1.0))
            take = min(int(masked.sum()), per[i] if i < steps - 1 else int(masked.sum()))
            if take:
                where = torch.topk(conf[0], take).indices
                x[0, lo + where] = guess[0, where]
            if inject:
                x = inject.tokens(step, x)
            step += 1
        if any(t in ends for t in x[0, lo:hi].tolist()):
            return x[0, p:hi].tolist()
    return x[0, p:].tolist()


def dream(model, enc, length, steps, inject=None):
    """Returns all generated token ids (the whole budget: Dream denoises the reply in one piece)."""
    kw = {}
    if inject:
        kw = {"generation_logits_hook_func": lambda i, x, logits: inject.logits(i, x, logits),
              "generation_tokens_hook_func": lambda i, x, logits: inject.tokens(i, x)}
    out = model.diffusion_generate(enc.input_ids.cuda(), attention_mask=enc.attention_mask.cuda(), max_new_tokens=length,
                                   steps=min(steps, length), temperature=0.2, top_p=0.95, alg="entropy", alg_temp=0.0,
                                   return_dict_in_generate=True, **kw)
    return out.sequences[0][enc.input_ids.shape[1]:].tolist()


def reply_text(tok, ids, family):
    """The reply up to its first end token, decoded."""
    stop = {"llada": ("<|eot_id|>", "<|endoftext|>"), "dream": ("<|endoftext|>", "<|im_end|>")}[family]
    stop_ids = {tok.convert_tokens_to_ids(s) for s in stop} | ({tok.eos_token_id} if tok.eos_token_id is not None else set())
    cut = next((i for i, t in enumerate(ids) if t in stop_ids), len(ids))
    return tok.decode(ids[:cut], skip_special_tokens=True), cut
