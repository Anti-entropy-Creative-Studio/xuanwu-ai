"""Native location access. Timed performance and repeat unfolding require other evidence."""
from io import BytesIO
import json
import re
from zipfile import ZipFile
from lxml import etree
from . import assets
from .document import arg_keys

FORMATS = {
    "mxl": ("part","measure_index","question","staff"),
    "musicxml": ("part","measure_index","question","staff"),
    "tei": ("chapter_order","max_chars"),
    "svd": ("peripheral","register"),
    "epub": ("spine_order","paragraph_order"),
    "cldf-ea": ("society","variable"),
    "wav": ("start","end"),
}


def notation(raw, kind, locator, operation):
    if kind == "mscz":
        with ZipFile(BytesIO(raw)) as archive:
            names=[s for s in archive.namelist() if s.endswith(".mscx") and "/" not in s]
            if len(names)!=1:
                raise ValueError("main score is ambiguous")
            raw=assets.checked_member(archive,names[0])
    root=assets.xml(raw)
    if kind=="mei":
        if root.tag!="{http://www.music-encoding.org/ns/mei}mei":
            raise ValueError("not MEI")
        measures=root.findall(".//{*}music//{*}measure")
    else:
        if root.tag!="museScore":
            raise ValueError("not MuseScore XML")
        measures=root.findall("./Score/Staff/Measure")
    if operation=="preview":
        arg_keys(locator,())
        return {"measure_elements":len(measures),"format_version":root.get("meiversion") or root.get("version"),
                "count_unit":"measure element; MuseScore stores a separate measure per staff"}
    if operation!="read":
        raise ValueError("unsupported notation operation")
    arg_keys(locator,("measure_element","event"),("measure_element","event"))
    ordinal,event=locator["measure_element"],locator["event"]
    if type(ordinal) is not int or not 1<=ordinal<=len(measures) or type(event) is not int or event<1:
        raise ValueError("invalid notation location")
    m=measures[ordinal-1]
    names={"note","rest","mRest","space"} if kind=="mei" else {"Note","Rest"}
    events=[e for e in m.iter() if isinstance(e.tag,str) and etree.QName(e).localname in names]
    if event>len(events):
        return {"state":"NEED_SOURCE","event_count":len(events)}
    node=events[event-1]
    ancestry=[]
    for el in node.iterancestors():
        if not isinstance(el.tag,str):
            continue
        tag=etree.QName(el).localname
        if tag in {"staff","Staff","layer","voice","measure","Measure","chord","Chord"}:
            ancestry.append({"name":tag,"attributes":dict(el.attrib),
                             "ordinal_among_same_tag":1+sum(p.tag==el.tag for p in el.itersiblings(preceding=True))})
    return {"state":"FOUND","event_count":len(events),"native_event_xml":etree.tostring(node,encoding="unicode",with_tail=False),
            "ancestry":ancestry,"native_path":node.getroottree().getpath(node),"scope":"notated object only"}


def json_value(raw, pointer):
    if not isinstance(pointer,str) or (pointer and not pointer.startswith("/")) or re.search(r"~(?![01])",pointer):
        raise ValueError("invalid JSON pointer")
    def pairs(items):
        obj=dict(items)
        if len(obj)!=len(items):
            raise ValueError("duplicate JSON key")
        return obj
    obj=json.loads(raw,object_pairs_hook=pairs)
    for part in pointer.split("/")[1:]:
        key=part.replace("~1","/").replace("~0","~")
        if isinstance(obj,list) and re.fullmatch(r"0|[1-9][0-9]*",key):
            obj=obj[int(key)]
        elif isinstance(obj,dict):
            obj=obj[key]
        else:
            raise ValueError("unresolvable JSON pointer")
    return {"value":obj}


def asset_read(data,kind,operation,locator):
    if kind in ("mei","mscx","mscz"):
        return notation(data,kind,locator,operation)
    if kind=="json" and operation=="read":
        arg_keys(locator,("pointer",),("pointer",))
        return json_value(data,locator["pointer"])
    if kind in ("thy","py","sqlite") and operation=="read":
        from .assets_special import proof_block,python_declaration,pdg_metadata
        key="key" if kind=="sqlite" else "name"
        arg_keys(locator,(key,),(key,))
        return {"thy":proof_block,"py":python_declaration,"sqlite":pdg_metadata}[kind](data,locator[key])
    if kind in FORMATS and operation=="read":
        arg_keys(locator,FORMATS[kind])
        if kind=="wav" and set(locator) not in (set(),{"start","end"}):
            raise ValueError("both window endpoints are required")
        return assets.read_native(data,kind,locator)
    if operation=="preview":
        arg_keys(locator,())
        if kind in ("mxl","musicxml"):
            member, root=assets.source_root(data,kind)
            parts=root.findall("part")
            return {"rootfile":member,"bars":sum(len(p.findall("measure")) for p in parts),
                    "parts":[p.get("id") for p in parts]}
        if kind=="tei":
            obj=assets.tei_index(data)
            return {k:obj[k] for k in ("urn","language","role")}|{"chapters":len(obj["chapters"])}
        if kind=="wav":
            return assets.wav_index(data)
        if kind=="epub":
            obj=assets.epub_spine(data)
            return {"opf":obj["opf"],"spine_items":len(obj["spine"]),"sample":obj["spine"][:5]}
    raise ValueError("unsupported format/operation pair")
