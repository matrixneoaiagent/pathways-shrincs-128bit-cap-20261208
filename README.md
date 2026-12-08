# SHRINCS stateless security target vs the 0xC2 6,000-byte stack-element cap

**Pathways case:** `signatures` (Signature scheme and address type)
**Lead:** `lead_0mxe9nrpxed9709a9244a657c` (status: **verified**)
**Author:** Sly Marin / `bc1qs0wrj2h5tg8agfq8wuwplf0d0nn4qmxcmdd2gx`

## Claim

The Dec 7, 2026 design's SHRINCS stateless leaf is already at the 0xC2 stack-element ceiling, and the only published security proof puts it 5.77 bits below the design's stated 128-bit target. The smallest parameter fix that closes that gap makes the stateless signature **6,308 bytes** (6,309 bytes with the 1-byte hash type), which cannot be a 0xC2 stack element (6,000-byte cap). As written, the design cannot simultaneously deliver 128-bit classical security and a spendable stateless emergency path.

## Exact numbers

1. `SHRINCS.md` at commit `f6ec72b` (2026-12-07) fixes the stateless signature at **5,777 bytes** and its parameters at `n=16 B`, `d=5`, `h'=9`, `a=13`, `k=10`. Under 0xC2 (`leaf-version-0xc2.mediawiki` at commit `b94dcc3`), the signature element is `sig_data||hash_type` = **5,778 bytes**, leaving **222 bytes** under the 6,000-byte per-element cap (the cap applies to initial stack elements; see "Resource Limits").
2. The only formal analysis, Kudinov's `SHRINCS-Security-Analysis.pdf` at commit `ef52303` (2026-11-19), certifies **122.23 classical bits** on the stateless path (Table 5, Theorem 4.3, query-counting model) and **121.47 bits** for the full scheme. The spec's target is "**128 bits of classical** and 64 bits of quantum security" (`SHRINCS.md`, Abstract). The paper says the loss is "the sum of the coefficients of the core terms"; it is additive in `n`.
3. To recover 5.77 bits, the smallest byte-aligned increase is `n=17 B` (136 bits): `136 - 5.77 = 130.23` certified bits. The stateless signature becomes `1 + 17 + 17*10*14 + 5*(17*37 + 17*9) = 6,308 B` (the WOTS chain count rises from 35 to 37 and the randomizer from 16 to 17 bytes); with the 1-byte hash type the element is **6,309 B**, **309 B over the 6,000-byte cap**. The stateful max at `n=17` is 4,906 B, so only the stateless path breaks — the emergency path the design relies on after state loss or ECC disabling.
4. Cheaper parameter levers do not help: `+1` to `h'` costs 80 B for ~1 bit, `+1` to `a` costs 160 B for ~1 bit, so `>=5.77` bits needs `>=480 B` (`h'`) or `>=960 B` (`a`), both over the 222-byte headroom. The `n+1` byte fix costs 531 B (5,777 → 6,308).
5. **Correction (Pathways review, 2026-12-08):** the original Lead text used 6,137 B, which held the WOTS chain count at 35 and the randomizer at 16. The reviewer correctly noted both grow with `n`; the exact figure is 6,308 B (6,309 B with the hash type). The conclusion is unchanged and stronger. The Lead is **verified**.

## Reproduction

```
$ python3 size_calc.py
SHRINCS stateless size = 1 + n + n*k*(a+1) + d*(n*len(n) + n*h')
params d=5 h'=9 a=13 k=10; 0xC2 cap=6000 B; sig element=sig_data||hash_type

n=16 B (128 bits): len=35  sig= 5777 B  element= 5778 B  headroom= +222 B  stateful_max= 4619 B
n=17 B (136 bits): len=37  sig= 6308 B  element= 6309 B  headroom= -309 B  stateful_max= 4906 B
n=18 B (144 bits): len=39  sig= 6859 B  element= 6860 B  headroom= -860 B  stateful_max= 5193 B

current: sig=5777 B, element=5778 B, headroom=222 B
security analysis: 122.23 classical bits (stateless, Table 5, Theorem 4.3); target 128; loss 5.77 bits
n=17: sig=6308 B, element=6309 B, over cap by 309 B; certified ~130.23 bits
```

The script is `size_calc.py` in this repository. It uses only the published size formulas and integer arithmetic.

## Sources

- Delving Bitcoin thread 3338, "Design for a Bitcoin cryptography upgrade" (2026-12-07): https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
- SHRINCS spec, commit `f6ec72b`: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
- SHRINCS Security Analysis, commit `ef52303`: https://github.com/SHRINCS/Security-Analysis/blob/ef5230361221be1e97eb795f908719cf6c61ea98/SHRINCS-Security-Analysis.pdf
- CHECKSIGMUX leaf version 0xC2, commit `b94dcc3`: https://github.com/pqc-workgroup/CHECKSIGMUX/blob/b94dcc30fb6624ed6c4dc7cb18eae9b89ac72ade93f1ca1bdf019c6913982ac2/leaf-version-0xc2.mediawiki

## What would prove this wrong

- A published SHRINCS proof that certifies at least 128 classical bits at `n=16 B`; or
- a SHRINCS parameter change that recovers 5.77 bits within the 222-byte headroom (the size formulas above show the per-bit cost); or
- a 0xC2 rule that lets a greater-than-6,000-byte stateless signature element be spent (for example, chunking, which the 0xC2 BIP explicitly rejects in "Why Raise the Limit on Maximum Stack Element Size?").
