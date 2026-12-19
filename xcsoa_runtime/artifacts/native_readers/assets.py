"""Offline adapters. Caller supplies already-authorized bytes, never a model-provided path."""
from __future__ import annotations

import hashlib
import io
import json
import wave
from fractions import Fraction
from pathlib import PurePosixPath
from zipfile import ZipFile

from lxml import etree

GENERATION = "native-r02.1"
LIMIT = 32 * 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()




def checked_member(archive, name, limit=LIMIT):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError("invalid container reference")
    entries = [i for i in archive.infolist() if i.filename == name]
    if len(entries) != 1:
        raise ValueError("missing or ambiguous container member")
    item = entries[0]
    if item.file_size > limit or item.file_size > 350 * max(1, item.compress_size):
        raise ValueError("member budget")
    with archive.open(item) as stream:
        raw = stream.read(limit + 1)
    if len(raw) != item.file_size or len(raw) > limit:
        raise ValueError("incomplete member")
    return raw


def xml(raw):
    if len(raw) > LIMIT:
        raise ValueError("XML budget")
    node = etree.fromstring(raw, etree.XMLParser(resolve_entities=False, no_network=True,
                            load_dtd=False, huge_tree=False, recover=False))
    if any(isinstance(n, etree._Entity) for n in node.iter()):
        raise ValueError("unresolved entity")
    return node


def source_root(raw, kind):
    if kind == "musicxml":
        return "", xml(raw)
    with ZipFile(io.BytesIO(raw)) as archive:
        container = xml(checked_member(archive, "META-INF/container.xml", 65536))
        roots = container.findall(".//{*}rootfile")
        if len(roots) != 1:
            raise ValueError("multiple rootfiles require selection")
        member = roots[0].get("full-path")
        return member, xml(checked_member(archive, member))


def _t(element, path, default=None):
    val = element.findtext(path)
    return val.strip() if val is not None else default


def _attributes(element, state, order, pos):
    for path, key in (("divisions","divisions"),("time/beats","beats"),("time/beat-type","beat_type")):
        val=_t(element,path)
        if val is not None:
            state[key]=val
            state[key+"_at"]=[order,pos,path]


def _measure(part, measure, order, state, part_id):
    number = measure.get("number")
    refs = {"part": part_id, "measure_index": order, "printed_measure": number}
    issues, events, changes = [], [], []
    cursor = Fraction(0)
    extent = Fraction(0)
    previous = None
    parent_attributes = dict(state)
    for pos, child in enumerate(measure, 1):
        tag = child.tag
        if tag == "attributes":
            _attributes(child,state,order,pos)
            changes.append({"child":pos,"values":dict(state)})
            if cursor and child.find("time") is not None:
                issues.append("mid-measure time change needs specialist review")
        elif tag in ("backup", "forward", "note"):
            event = {"child":pos, "kind":tag, "onset_quarters":str(cursor)}
            if tag == "note":
                event.update(staff=_t(child,"staff","1"), voice=_t(child,"voice"),
                             rest=child.find("rest") is not None, chord=child.find("chord") is not None,
                             grace=child.find("grace") is not None,
                             pitch=[_t(child,"pitch/step"),_t(child,"pitch/alter"),_t(child,"pitch/octave")],
                             ties=[a.get("type") for a in child.findall("tie")])
            try:
                value = Fraction(_t(child, "duration", "0" if event.get("grace") else ""))
                div = Fraction(state.get("divisions", ""))
                quarters = value / div
                if div <= 0 or quarters < 0 or (quarters == 0 and not event.get("grace")):
                    raise ValueError
                event.update(duration=str(value),divisions=str(div),duration_quarters=str(quarters))
                if tag == "backup":
                    cursor -= quarters
                    previous = None
                elif event.get("chord"):
                    if previous is None or previous[1:] != (event["staff"],event["voice"]):
                        issues.append("unresolved previous chord note")
                    else:
                        event["onset_quarters"] = str(previous[0])
                        extent = max(extent, previous[0] + quarters)
                else:
                    previous = (cursor,event.get("staff"),event.get("voice")) if tag == "note" else None
                    cursor += quarters
                extent = max(extent, cursor)
                if cursor < 0:
                    issues.append("cursor before measure origin")
            except (ValueError, ZeroDivisionError):
                issues.append("invalid or missing divisions/duration")
            events.append(event)
    try:
        expected = Fraction(state["beats"]) * 4 / Fraction(state["beat_type"])
        if extent > expected:
            issues.append("meter overflow")
    except (KeyError, ValueError, ZeroDivisionError):
        issues.append("unresolved meter")
    return {"locator":refs,"attributes_inherited":parent_attributes,"attributes":dict(state),
            "attribute_events":changes,"events":events,"extent_quarters":str(extent),
            "temporal_issues":sorted(set(issues))}




def score_view(index, part, bar, question, staff=None):
    bars = [b for b in index["bars"] if b["locator"]["part"]==part and b["locator"]["measure_index"]==bar]
    if len(bars)!=1:
        return {"state":"NEED_SOURCE","missing":["unique part/measure"]}
    b=bars[0]
    base={"version":index["version"],"locator":b["locator"],"rootfile":index["rootfile"],
          "generation":index["parser"],"mode":"native","model_call":None}
    if question=="divisions":
        return dict(base,state="PASS" if b["attributes"].get("divisions") else "NEED_SOURCE",
                    value=b["attributes"].get("divisions"),source=b["attributes"].get("divisions_at"),
                    meaning="divisions in effect at measure end")
    if question!="rest_onset":
        raise ValueError("unknown score projection")
    rests=[e for e in b["events"] if e.get("staff")==staff and e.get("rest")]
    if b["temporal_issues"] or not rests:
        return dict(base,state="NEED_SOURCE",missing=b["temporal_issues"] or ["staff rest"],events=[])
    end=rests[0]["child"]
    deps=[{"child":e["child"],"kind":e["kind"],"onset_quarters":e["onset_quarters"],
           "duration_quarters":e["duration_quarters"],"staff":e.get("staff"),"voice":e.get("voice"),
           "chord":e.get("chord")} for e in b["events"] if e["child"]<=end]
    return dict(base,state="PASS",rest=rests[0],dependencies=deps,
                attribute_source=b["attributes"].get("divisions_at"))


def wav_index(raw):
    with wave.open(io.BytesIO(raw)) as track:
        frames,rate,width,channels=track.getnframes(),track.getframerate(),track.getsampwidth(),track.getnchannels()
        if frames*width*channels>LIMIT:
            raise ValueError("PCM budget")
        payload=track.readframes(frames)
        if len(payload)!=frames*width*channels:
            raise ValueError("truncated PCM payload")
        return {"kind":"pcm_audio","version":sha(raw),"frames":frames,"sample_rate_hz":rate,
                "channels":channels,"sample_width_bytes":width,"duration_seconds":str(Fraction(frames,rate)),
                "interval":"[start,end) PCM sample frames","pcm_sha256":sha(payload),"parser":GENERATION}


def wav_window(raw, start, end):
    with wave.open(io.BytesIO(raw)) as stream:
        if not 0<=start<end<=stream.getnframes() or (end-start)*stream.getsampwidth()*stream.getnchannels()>65536:
            raise ValueError("frame range")
        stream.setpos(start)
        data=stream.readframes(end-start)
        if len(data)!=(end-start)*stream.getsampwidth()*stream.getnchannels():
            raise ValueError("incomplete PCM window")
        return {"first_frame":start,"end_exclusive":end,"pcm_sha256":sha(data),"bytes":len(data)}


def tei_index(raw):
    root=xml(raw)
    divs=root.xpath(".//*[local-name()='div' and (@type='edition' or @type='translation')]")
    if len(divs)!=1:
        raise ValueError("edition selection required")
    div=divs[0]
    chapters=div.xpath(".//*[local-name()='div' and @subtype='chapter']")
    header=root.find(".//{*}teiHeader")
    if header is None or not chapters:
        raise ValueError("missing edition header or chapters")
    return {"kind":"tei_edition","version":sha(raw),"parser":GENERATION,"urn":div.get("n"),
            "language":div.get("{http://www.w3.org/XML/1998/namespace}lang"),"role":div.get("type"),
            "editors":[{"name":" ".join(e.itertext()).strip(),"role":e.get("role")} for e in header.findall(".//{*}editor")],
            "chapters":[{"order":i,"n":c.get("n"),"milestones":[[m.get("unit"),m.get("n")] for m in c.iterfind(".//{*}milestone")],
                         "native_c14n_sha256":sha(etree.tostring(c,method="c14n"))} for i,c in enumerate(chapters,1)]}


def svd_register(raw, peripheral, name):
    root=xml(raw)
    peripherals={p.findtext("name"):p for p in root.findall("./peripherals/peripheral")}
    if peripheral not in peripherals:
        return {"state":"NEED_SOURCE","missing":[peripheral]}
    p=peripherals[peripheral]
    base=p.findtext("baseAddress")
    visited=[]
    while p is not None:
        own=p.findtext("name")
        if own in visited:
            return {"state":"NEED_SOURCE","missing":["acyclic inheritance"]}
        visited.append(own)
        matches=[r for r in p.findall("./registers/register") if r.findtext("name")==name]
        if matches:
            off=matches[0].findtext("addressOffset")
            if base is None or off is None or len(matches)!=1:
                break
            return {"state":"PASS","kind":"svd_example","version":sha(raw),"peripheral":peripheral,
                    "register":name,"explicit_base":base,"offset":off,"defined_in":own,"chain":visited,
                    "address":hex(int(base,0)+int(off,0)),"address_unit_bits":root.findtext("addressUnitBits")}
        p=peripherals.get(p.get("derivedFrom"))
    return {"state":"NEED_SOURCE","missing":[name],"chain":visited}


def tei_read(raw, order, max_chars=400):
    if type(order) is not int or order<1 or not 1<=max_chars<=2000:
        raise ValueError("chapter/text budget")
    root=xml(raw)
    chapters=root.xpath(".//*[local-name()='div' and (@type='edition' or @type='translation')]//*[local-name()='div' and @subtype='chapter']")
    if order>len(chapters):
        return {"state":"NEED_SOURCE","missing":["chapter"]}
    c=chapters[order-1]
    text=" ".join(" ".join(c.itertext()).split())
    return {"state":"PASS","version":sha(raw),"locator":{"chapter_order":order,"printed_chapter":c.get("n")},
            "native_c14n_sha256":sha(etree.tostring(c,method="c14n")),"text":text[:max_chars],"truncated":len(text)>max_chars}


def epub_spine(raw):
    """Also accepts a source ZIP with exactly one epub container below src/."""
    import posixpath
    from urllib.parse import unquote,urlsplit
    with ZipFile(io.BytesIO(raw)) as z:
        names=set(z.namelist())
        cont=[s for s in names if s=="META-INF/container.xml" or s.endswith("/src/META-INF/container.xml")]
        if len(cont)!=1:
            raise ValueError("ambiguous or absent EPUB container")
        prefix=cont[0][:-len("META-INF/container.xml")]
        root=xml(checked_member(z,cont[0],65536)).find(".//{*}rootfile")
        opf=prefix+root.get("full-path")
        package=xml(checked_member(z,opf))
        manifest={e.get("id"):e.get("href") for e in package.findall("./{*}manifest/{*}item")}
        parts=[]
        for i,e in enumerate(package.findall("./{*}spine/{*}itemref"),1):
            rid=e.get("idref")
            if rid not in manifest:
                raise ValueError("unresolved spine reference")
            uri=urlsplit(manifest[rid])
            if uri.netloc or uri.scheme or posixpath.isabs(uri.path):
                raise ValueError("external spine member")
            path=posixpath.normpath(posixpath.join(posixpath.dirname(opf),unquote(uri.path)))
            if not path.startswith(prefix) or path.startswith("../") or path not in names:
                raise ValueError("missing spine content")
            parts.append({"order":i,"idref":rid,"member":path})
        if not parts:
            raise ValueError("empty spine")
        return {"version":sha(raw),"parser":GENERATION,"kind":"epub_spine","opf":opf,"spine":parts}


def cldf_ea(raw,society,variable):
    """D-PLACE v3.3 restricted metadata read. Validates joins rather than equating 0, ranges and NA."""
    import csv,re
    with ZipFile(io.BytesIO(raw)) as z:
        matches=[s for s in z.namelist() if s.endswith("/cldf/StructureDataset-metadata.json")]
        if len(matches)!=1:
            raise ValueError("ambiguous CLDF metadata")
        base=matches[0].rsplit("/",1)[0]+"/"
        meta=json.loads(checked_member(z,matches[0]))
        tables={t["url"] for t in meta["tables"]}
        def lookup(filename,**keys):
            if filename not in tables:
                raise ValueError("undeclared table")
            info=z.getinfo(base+filename)
            if info.file_size>64*1024*1024 or len([a for a in z.infolist() if a.filename==info.filename])!=1:
                raise ValueError("CLDF budget or duplicate")
            with z.open(info) as fh:
                reader=csv.DictReader(io.TextIOWrapper(fh,encoding="utf-8-sig",newline=""))
                found=[]
                for row in reader:
                    if all(row.get(k)==v for k,v in keys.items()):
                        found.append(row)
                        if len(found)>1:break
            return found[0] if len(found)==1 else None
        data=lookup("data.csv",Soc_ID=society,Var_ID=variable)
        if data is None:
            return {"state":"NEED_SOURCE","missing":["unique data row"]}
        soc=lookup("societies.csv",ID=society)
        var=lookup("variables.csv",ID=variable)
        code=lookup("codes.csv",ID=data["Code_ID"],Var_ID=variable) if data["Code_ID"] else None
        keys=[s.strip() for s in data["Source"].split(";") if s.strip()]
        bib=checked_member(z,base+"sources.bib").decode()
        anchored=set(re.findall(r"(?m)^@\w+\{([^,]+),",bib))
        missing=[k for k in keys if k not in anchored]
        if not soc or not var or (data["Code_ID"] and not code):missing.append("unresolved foreign key")
        return {"state":"NEED_SOURCE" if missing else "PASS","version":sha(raw),"kind":"cldf_observation",
                "table":base+"data.csv","id":data["ID"],"society_id":society,"variable_id":variable,
                "focal_year":(soc or {}).get("main_focal_year"),"row_year":data["year"],"source_keys":keys,
                "code_id":data["Code_ID"],"value_literal":data["Value"],"label":(code or {}).get("Name"),
                "source_observation_by_named_person":"UNKNOWN","missing":missing}


def score_lookup(raw, kind, locator):
    """Open one native XML tree. Resolve inherited attributes and the requested measure only."""
    order=locator["measure_index"]; part_id=locator["part"]; question=locator["question"]
    if type(order) is not int or order<1 or question not in {"divisions","rest_onset"}:
        raise ValueError("unknown score location")
    member,node=source_root(raw,kind)
    if node.tag!="score-partwise":
        raise ValueError("unsupported score type")
    parts=[p for p in node.findall("part") if p.get("id")==part_id]
    if len(parts)!=1:
        return {"state":"NEED_SOURCE","missing":["unique part/measure"]}
    measures=parts[0].findall("measure")
    if order>len(measures):
        return {"state":"NEED_SOURCE","missing":["unique part/measure"]}
    state={}
    # XML attributes may change in the middle of a measure. The short view explicitly
    # asks for the final applicable value; it does not compute any score events.
    for i,m in enumerate(measures[:order if question=="divisions" else order-1],1):
        for attr in m.iterfind("attributes"):
            _attributes(attr,state,i,m.index(attr)+1)
    selected=measures[order-1]
    if question=="divisions":
        bar={"locator":{"part":part_id,"measure_index":order,"printed_measure":selected.get("number")},
             "attributes":state}
    else:
        bar=_measure(parts[0],selected,order,state,part_id)
    index={"bars":[bar],"version":sha(raw),"parser":GENERATION,"rootfile":member}
    return score_view(index,part_id,order,question,locator.get("staff"))


def read_native(raw, kind, locator):
    """Deterministic read-only operation on authorized source bytes; no ambient IO."""
    if len(raw)>96*1024*1024:
        raise ValueError("asset budget")
    if kind in ("musicxml","mxl"):
        return score_lookup(raw,kind,locator)
    if kind=="tei":
        return tei_read(raw,locator["chapter_order"],locator.get("max_chars",400))
    if kind=="wav":
        index=wav_index(raw)
        return dict(index,window=wav_window(raw,locator["start"],locator["end"])) if "start" in locator else index
    if kind=="svd":
        return svd_register(raw,locator["peripheral"],locator["register"])
    if kind=="cldf-ea":
        return cldf_ea(raw,locator["society"],locator["variable"])
    if kind=="epub":
        index=epub_spine(raw)
        order=locator["spine_order"]
        if type(order) is not int or not 1<=order<=len(index["spine"]):
            raise ValueError("spine order")
        part=index["spine"][order-1]
        with ZipFile(io.BytesIO(raw)) as z:
            content=checked_member(z,part["member"])
            root=xml(content)
            body=root.find(".//{*}body")
            if body is None:
                return {"state":"NEED_SOURCE","missing":["body"]}
            paragraphs=body.findall(".//{*}p")
            ordinal=locator.get("paragraph_order",1)
            if type(ordinal) is not int or not 1<=ordinal<=len(paragraphs):
                return {"state":"NEED_SOURCE","missing":["paragraph"]}
            p=paragraphs[ordinal-1]
            excerpt=" ".join(" ".join(p.itertext()).split())
            return {"state":"PASS","version":sha(raw),"part":part,"paragraph_order":ordinal,
                    "member_sha256":sha(content),"paragraph_c14n_sha256":sha(etree.tostring(p,method="c14n")),
                    "excerpt":excerpt[:600],"truncated":len(excerpt)>600}
    raise ValueError("unsupported adapter")
