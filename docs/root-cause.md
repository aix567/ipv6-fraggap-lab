# Root cause — CVE-2026-53362

`net/ipv6/ip6_output.c`, `__ip6_append_data()`. Reproduced in this lab; the splat
and the accounting that produces it are in `kasan-trace.txt`.

## The bug

In the new-skb path, after `datalen = length + fraggap`:

     alloclen = fragheaderlen + transhdrlen;
     pagedlen = datalen - transhdrlen;      /* fraggap not subtracted */

     alloc_extra = hh_len + dst_exthdrlen + trailer_len + sizeof(struct frag_hdr);
     alloclen += alloc_extra;
     ...
     fraglen = datalen + fragheaderlen;
     copy = datalen - transhdrlen - fraggap - pagedlen;
     data = skb_put(skb, fraglen - pagedlen);
     ...
     skb_copy_and_csum_bits(skb_prev, maxfraglen, data + transhdrlen, fraggap, ...);

`fraggap` is the number of bytes by which the previous skb overran `maxfraglen`.
They are copied into the new skb's linear area at `data + transhdrlen`, but the
linear area was sized `fragheaderlen + transhdrlen` — without them. `pagedlen`
meanwhile claims the same bytes will arrive as page fragments. So the copy of
`fraggap` bytes runs past the linear data and lands in `skb_shared_info`.

`copy` collapsing to `-fraggap` is the visible symptom: the accounting says the
new skb already holds `fraggap` bytes that were never put there.

## Why the copy is not rejected

`copy < 0` used to be a hard `-EINVAL`. It is tolerated only when the caller is
`MSG_SPLICE_PAGES`, i.e. from `splice(2)` or `sendmsg` with that flag, so the
trigger must splice from a pipe. `paged` is set for exactly that case (device has
`NETIF_F_SG`, `getfrag == ip_generic_getfrag`).

## Trigger geometry

Reaching the branch needs the previous skb to be over `maxfraglen`:

    socket IPV6_MTU        1287      -> mtu, and maxfraglen = 1272 with a 352-byte header
    type-4 routing header  312       -> fragheaderlen 352 (40 ipv6 + 312 srh)
    first splice           927       -> skb->len 1287, i.e. 15 past maxfraglen
    second splice          20        -> fraggap 15, copy -15

Instrumented run (values straight from the lab):

    DBG new_skb copy=-15 len=20 fraggap=15 paged=1 pagedlen=35 datalen=35
        skb_len=1287 maxfraglen=1272 mtu=1287 cork=955

`IPV6_PMTUDISC_OMIT` is needed or the second splice dies with `EMSGSIZE`
(`cork->length + length > maxnonfragsize - headersize`). The routing header must
pass `seg6_validate_srh()`: type 4, `(hdrlen + 1) * 8 == len`, `first_segment <=
hdrlen / 2 - 1`, `segments_left <= first_segment + 1`.

## What lands where

`skb_shared_info` sits at the end of the skb head allocation, so a 15-byte write
at its start hits `nr_frags` (offset 0x02) and the dataref area, and the write
stays inside the kmalloc object. That is why KASAN does not report an
out-of-bounds here — the corruption is structural, not a redzone trip.

In the lab, nothing grooms the `frags[]` array, so `nr_frags` says "one fragment"
while `frags[0]` still holds whatever the reused object contained. On socket
close the release path walks it and faults:

    BUG: KASAN: null-ptr-deref in skb_release_data+0x239/0x370
    Read of size 8 at addr 0000000000000008

With grooming (a stale but valid `skb_frag_t` planted in `frags[0]`) the same
write becomes an unmatched page put instead of a crash — that is the primitive
the kernelCTF exploit builds on.

## The fix

`736b380e28d0` (mainline), backported as `14200d435af9` and friends:

     alloclen = fragheaderlen + transhdrlen + fraggap;
     pagedlen = datalen - transhdrlen - fraggap;

Both sides of the equation now account for the carried bytes, so they stay in the
linear area and never reach `skb_shared_info`.

## Version coverage

Affected from 6.0; fixed in 6.1.177, 6.6.144, 6.12.95, 6.18.38, 7.1.3. This lab
builds 6.12.90, below the fix, so no revert is applied. Stock 6.12.95 and later
must fail `MODE=poc`.

## Attribution

Geometry and the exploitation direction are from the kernelCTF writeup
(`CVE-2026-53362_lts`, google/security-research). The lab, instrumentation and
assert are this repository's.
