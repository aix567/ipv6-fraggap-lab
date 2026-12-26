# CVE-2026-53362 — IPv6 fraggap out-of-bounds write (`__ip6_append_data`)

`fraggap` bytes carried over from the previous skb are copied into a new skb's
linear area that was sized without them, so the copy lands in `skb_shared_info`.
Unprivileged: a UDP/IPv6 socket on loopback with `UDP_CORK` and two `splice()` calls.

Status: **trigger reproduced in the lab, KASAN report captured.** Not weaponised
past the crash yet.

## Result

    $ MODE=poc ./lab/run.sh
    PASS: matched skb_release_data|null-ptr-deref

    DBG new_skb copy=-15 len=20 fraggap=15 paged=1 pagedlen=35 datalen=35
        skb_len=1287 maxfraglen=1272 mtu=1287 cork=955
    BUG: KASAN: null-ptr-deref in skb_release_data+0x239/0x370
    Read of size 8 at address 0000000000000008

Full report: `docs/kasan-trace.txt`. Analysis: `docs/root-cause.md`.

The `DBG` line is instrumentation that `lab/kernel.sh` adds at the vulnerable
site, so the run is graded on the accounting, not on which pointer the corruption
happens to break.

## Bug

     alloclen = fragheaderlen + transhdrlen;
     pagedlen = datalen - transhdrlen;      /* fraggap not subtracted */

Fixed in `736b380e28d0` by adding `+ fraggap` to `alloclen` and subtracting it
from `pagedlen`. Affected from 6.0; fixed in 6.1.177, 6.6.144, 6.12.95, 6.18.38,
7.1.3.

## Lab

    ./lab/kernel.sh            # 6.12.90, KASAN — below the fix, no revert needed
    ./lab/rootfs.sh
    MODE=poc ./lab/run.sh      # PASS on the accounting line + release fault

Geometry: `IPV6_MTU` 1287 with a 312-byte type-4 routing header gives `maxfraglen`
1272; a 927-byte first splice builds a 1287-byte skb (15 past the limit) and a
20-byte second splice computes `fraggap = 15`, `copy = -15`.
`IPV6_PMTUDISC_OMIT` keeps the second splice from dying with `EMSGSIZE`.

## Verified on

| kernel | result |
|---|---|
| 6.12.90 (vulnerable) | PASS — `copy=-15`, `skb_release_data` fault |
| 6.12.95+ (fixed) | not run yet — must FAIL |

## Limits

- No grooming, so `frags[0]` is stale garbage and the kernel faults on release.
  With a planted `skb_frag_t` the same write is an unmatched page put, which is
  the real primitive; that is the next step, not something this repo claims.
- Loopback only.
- Kernel prints one `DBG` line per new skb (lab instrumentation, not upstream).

## Attribution

Geometry and the exploitation direction: kernelCTF writeup for
`CVE-2026-53362_lts` (google/security-research). Lab, instrumentation and assert:
this repository.

## License

GPL-2.0-only.
