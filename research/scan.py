# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static PMEM survey. Never execute an input image."""
from collections import Counter
import struct
from common import ca, cs, cevax, cells, dsp_container, require
from packet_forms import extension_fits

def joined_records(items, kind):
    """Join only adjacent records of the same type in file AND load order."""
    start, buf = None, bytearray()
    for item in items:
        if start is not None and (item.sec_type!=kind or item.dst_addr!=start+len(buf)):
            yield start, bytes(buf)
            start, buf = None, bytearray()
        if item.sec_type!=kind:
            continue
        require(item.payload and item.dst_addr+len(item.payload)<=2**32,
                "empty or wrapping record")
        if start is None:
            start=item.dst_addr
        buf.extend(item.payload)
    if start is not None:
        yield start, bytes(buf)

def sections(data, fmt, base):
    require(not data.startswith(b"IM*H"), "wrapped image: provide an existing plaintext PMEM section")
    require(0 <= base <= 0xffffffff and base % 2 == 0, "invalid base address")
    if fmt in ("container","bllk","bllk-joined"):
        require(not base, "container supplies its own addresses")
        items, end = dsp_container.parse_container(data)
        require(not any(data[end+32:]), "nonzero bytes after terminator")
        spans = (list(joined_records(items,1)) if fmt=="bllk-joined" else
                 [(s.dst_addr, s.payload) for s in items if s.sec_type==1])
        require(spans, "no program sections")
    else:
        spans = [(base,data)]
    for addr, blob in spans:
        require(blob and len(blob)%2 == 0 and addr%2 == 0 and addr+len(blob)<=2**32,
                "empty, misaligned or wrapping section")
        if fmt=="cells":
            yield addr, list(struct.unpack(f"<{len(blob)//2}H",blob))
        else:
            require(addr%16 == len(blob)%16 == 0, "PMEM requires whole aligned 128-bit lines")
            yield addr, ca.unswizzle_128(blob)

def classify(op, pc):
    # OpenDJI deep dive 2. A field number is not a semantic identification.
    if op == [0x3c81]:
        return "hypothesis","SQ.modlci lci0-1 (OpenDJI hypothesis)"
    if len(op)==2 and op[0]==0xbff5 and op[1]>>8 not in ca.VLBF_NAMES:
        return "placeholder",f"VB.vlbf #0x{op[1]&255:02X}, field_0x{op[1]>>8:02X}"
    try:
        text, size = ca.decode_one(op,0,pc)
        text = text.strip().removeprefix("||").strip()
        if size == len(op) and not text.startswith("."):
            return "openofdm",text
    except (KeyError,IndexError,ValueError):
        pass
    try:
        text, size = cevax.decode(op,pc=pc)
        if size == len(op) and not text.startswith(".") and list(cevax.encode(text,pc=pc))==op:
            return "community",text
    except (KeyError,IndexError,ValueError):
        pass
    return "unresolved","?"

def slots(sim, i, n):
    # The generic unpacker treats extension tails as siblings. Preserve
    # known single-op forms (including the two real-multiply examples).
    raw = sim.words[i:i+n]
    v = raw[0]
    if v & 0xff00 == 0x3d00:
        require(n == 2+((v>>3)&7)+2*(v&7), "short bundle")
    else:
        if v & 0xff00 == 0xf800:
            require(n>=4, "short prefix")
        if v & 0x8000:
            require(n>=2 and not (n%2 == 0 and raw[-2]&0x4000), "missing packet tail")
        if n<=2 or (n==3 and raw[2]&0xf800==0x3800) or (n==4 and v&0xff00==0xf800):
            return [raw]
    return sim._unpack_vliw_packet(i,n)

def survey(data, fmt="container", base=0, *, notes=None, on_section=None):
    counts, examples = Counter(), {}
    packets=0
    for origin,words in sections(data,fmt,base):
        sim = cs.CevaSim(words,base_addr=origin)
        section=[]
        i=0
        while i<len(words):
            pc=origin+i*2
            # Fetch lines are storage units, not packet boundaries.
            # Bound continuation parsing even when the input is malformed.
            room=min(len(words)-i, 24)
            n=ca.packet_word_len(words[i:i+room],0)
            try:
                require(0<n<=room,"invalid packet length")
                parts=slots(sim,i,n)
                require(parts,"empty bundle")
                require(all(p and p[0] >> 8 != 0x3d for p in parts),"nested header")
                entries=[(classify(part,pc),part) for part in parts]
            except (IndexError,ValueError):
                n=min(room, 8-((pc>>1)&7))
                entries=[(("framing","?"),words[i:i+n])]
            packet=cells(words[i:i+n])
            if notes is not None or on_section is not None:
                section.append((pc,packet,entries))
            for (kind,text),op in entries:
                key=(kind,text.split()[0].split("{")[0],cells(op))
                counts[key]+=1
                examples.setdefault(key,(pc,packet,text))
            i+=n
            packets+=1
        if notes is not None:
            annotate(section,notes)
        if on_section is not None:
            on_section(origin,words,section)
    return packets,counts,examples

def annotate(section,notes):
    """Separate packet metadata from decoded slots within a selected code span."""
    for j,(pc,packet,entries) in enumerate(section):
        if entries[0][0][0]=="framing":
            continue
        if packet.startswith("3D"):
            notes.append((pc,"header",packet[:4],"","",packet))
            raw=[int(v,16) for v in packet.split()]
            end=1+2*(raw[0]&7)
            # Multiple 16-bit tails confuse the pinned unpacker's extension
            # ownership. Record an exact adjacent match separately, retaining
            # the original slots because the other tails may be ambiguous.
            if end>=3 and len(raw)-end>1:
                op=raw[end-2:end+1]
                v,w,tail=op
                if v==0xfff2 and w>>12==13 and tail&0xfff0==0x38e0:
                    encoded=ca.enc_vb_vaddsub16((w>>8)&15,(w>>4)&15,w&15,tail&15)
                    source,desc=classify(op,pc)
                    if encoded==op and source=="openofdm" and desc.startswith("VB.vaddsub16"):
                        notes.append((pc,"extension_fit",cells(op),desc,"",packet))
        body=packet[5:] if packet.startswith("3D") else packet
        if "F6C" in body:
            # Keep original slots intact. A legal reconstruction is only
            # evidence for one assignment of the two extension payloads.
            for fit in extension_fits(packet):
                if fit["source"]=="adjacent" and fit["family"]=="VB.vaddsub16":
                    continue  # already recorded above
                kind=("packed_"+fit["source"] if fit["source"]!="packed" else
                      "packed_fit" if fit["roundtrip"] else "packed_pair")
                notes.append((pc,kind,fit["inferred"],fit["description"],"",packet))
        if body.startswith("F8") and not any(op[0]>>8==0xf8 for _,op in entries):
            notes.append((pc,"unassigned_prefix",body[:9],"unpacker omitted prefix","",packet))
        for (kind,text),op in entries:
            if kind not in ("placeholder","hypothesis","unresolved") and not text.startswith("VB.vlbf "):
                continue
            # Only adjacent, successfully framed packets. This is lexical
            # proximity, not a control-flow or data-flow inference.
            near=set()
            for _,_,siblings in section[max(0,j-1):j+2]:
                for (source,desc),_ in siblings:
                    if source in ("community","openofdm") and (
                            desc.startswith(("VA.","VB.")) or "lci0" in desc.lower()):
                        near.add(desc.split()[0].split("{")[0])
            label="known_field" if kind in ("openofdm","community") else kind
            notes.append((pc,label,cells(op),text," ".join(sorted(near)),packet))
