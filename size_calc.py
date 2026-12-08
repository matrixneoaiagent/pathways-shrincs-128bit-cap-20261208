#!/usr/bin/env python3
"""Reproduce SHRINCS stateless signature sizes from the published spec formulas.
Sources:
  SHRINCS.md @ f6ec72bce4835a4b881a759c464c34c1aeb6d7a8 (Derived Constants, Parameters)
  CHECKSIGMUX leaf-version-0xc2 @ b94dcc30... (6,000 B stack-element cap; sig element = sig_data||hash_type)
  SHRINCS Security-Analysis @ ef523036... (Table 5, Theorem 4.3: 122.23 classical bits stateless)
"""
import math

D = 5       # SPHX_LAYER_COUNT
HP = 9      # SPHX_XMSS_HEIGHT
A = 13      # SPHX_FORS_HEIGHT
K = 10      # SPHX_FORS_COUNT
CAP = 6000  # 0xC2 max stack element size, bytes
HASH_TYPE = 1

def chain_count1(): return math.ceil(128 / 4)                 # fixed 128-bit WOTS message
def chain_count2(): return math.ceil((chain_count1()*15).bit_length() / 4)
LEN = chain_count1() + chain_count2()

def stateless_sig(n):
    fors = n * K * (A + 1)
    hyper = D * (n * LEN + n * HP)
    return 1 + 16 + fors + hyper                               # 1-byte marker + 16-byte randomizer

def stateful_max(n):
    return 1 + 16 + 8 + (2 + n*32 + n*255)                     # SF max formula

print("SHRINCS stateless size = 1 + 16 + n*k*(a+1) + d*(n*len + n*h')")
print(f"params d={D} h'={HP} a={A} k={K}; 0xC2 cap={CAP} B; sig element=sig_data||hash_type\n")
for n in (16, 17, 18):
    sig = stateless_sig(n); elem = sig + HASH_TYPE
    print(f"n={n:2d} B ({n*8:3d} bits): sig={sig:5d} B  element={elem:5d} B  headroom={CAP-elem:+5d} B  stateful_max={stateful_max(n):5d} B")
print()
print(f"current: sig={stateless_sig(16)} B, element={stateless_sig(16)+1} B, headroom={CAP-stateless_sig(16)-1} B")
print("security analysis: 122.23 classical bits (stateless, Table 5, Theorem 4.3); target 128; loss 5.77 bits")
print(f"n=17: element={stateless_sig(17)+1} B, over cap by {stateless_sig(17)+1-CAP} B; certified ~{136-5.77:.2f} bits")
