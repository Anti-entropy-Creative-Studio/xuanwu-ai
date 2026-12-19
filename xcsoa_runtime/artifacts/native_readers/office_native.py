"""Read-only OOXML and strict CSV adapters. Paths are host handles, never model inputs."""
from collections import Counter
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from zipfile import ZipFile
import csv
import datetime
import os
import posixpath
import re
from lxml import etree as ET
from openpyxl.formula.tokenizer import Tokenizer
from openpyxl.styles.numbers import BUILTIN_FORMATS, is_date_format
from openpyxl.utils.cell import coordinate_to_tuple, get_column_letter, range_boundaries
from openpyxl.utils.datetime import from_excel, WINDOWS_EPOCH, MAC_EPOCH

NS = {
    's':'http://schemas.openxmlformats.org/spreadsheetml/2006/main',
    'r':'http://schemas.openxmlformats.org/officeDocument/2006/relationships',
    'w':'http://schemas.openxmlformats.org/wordprocessingml/2006/main',
    'p':'http://schemas.openxmlformats.org/presentationml/2006/main',
    'a':'http://schemas.openxmlformats.org/drawingml/2006/main',
    'c':'http://schemas.openxmlformats.org/drawingml/2006/chart',
    'rel':'http://schemas.openxmlformats.org/package/2006/relationships',
}
def q(prefix, name):
    return '{%s}%s' % (NS[prefix], name)

def checked_xml(data):
    root = ET.fromstring(data, ET.XMLParser(resolve_entities=False, load_dtd=False, no_network=True))
    if root.getroottree().docinfo.doctype:
        raise ValueError('DTD_UNSUPPORTED')
    return root

@contextmanager
def package(path):
    with ZipFile(path) as z:
        infos = z.infolist()
        if len(infos)>8192 or sum(i.file_size for i in infos)>384*1024**2:
            raise ValueError('PACKAGE_BUDGET')
        names=set()
        for i in infos:
            name=PurePosixPath(i.filename)
            if (i.filename in names or name.is_absolute() or '..' in name.parts or '\\' in i.filename
                    or i.flag_bits & 1 or i.file_size>96*1024**2 or i.file_size>max(4096,i.compress_size*500)):
                raise ValueError('PACKAGE_POLICY')
            names.add(i.filename)
        yield z

def root(z, part):
    return checked_xml(z.read(part))

def relations(z, part):
    file=PurePosixPath(part)
    key=str(file.parent / '_rels'/ (file.name+'.rels'))
    if key not in z.namelist():
        return {}
    result={}
    for r in root(z,key):
        external=r.get('TargetMode')=='External'
        raw=r.get('Target','')
        target=None if external else (raw.lstrip('/') if raw.startswith('/') else posixpath.normpath(posixpath.join(str(file.parent),raw)))
        if target and (target.startswith('../') or '\\' in target or ':' in target):
            raise ValueError('INVALID_OPC_TARGET')
        result[r.get('Id')]={'type':r.get('Type','').rsplit('/',1)[-1], 'target':target,'external':external,
                              'available':bool(target and target in z.namelist())}
    return result

def catalog(z):
    book=root(z,'xl/workbook.xml')
    links=relations(z,'xl/workbook.xml')
    return [{'sheet':s.get('name'),'sheet_id':s.get('sheetId'),'visibility':s.get('state','visible'),
             'part':links[s.get(q('r','id'))]['target']} for s in book.findall('s:sheets/s:sheet',NS)]

def worksheet(z, name):
    return next(s['part'] for s in catalog(z) if s['sheet']==name)

def cell_formats(z):
    if 'xl/styles.xml' not in z.namelist():
        return []
    s=root(z,'xl/styles.xml')
    codes=dict(BUILTIN_FORMATS)
    codes.update({int(n.get('numFmtId')):n.get('formatCode') for n in s.findall('s:numFmts/s:numFmt',NS)})
    return [codes.get(int(n.get('numFmtId','0')),'UNKNOWN') for n in s.findall('s:cellXfs/s:xf',NS)]

def shared(z):
    if 'xl/sharedStrings.xml' not in z.namelist():
        return []
    return [''.join(v.itertext()) if not len(v) else ''.join(x.text or '' for x in v.findall('.//s:t',NS))
            for v in root(z,'xl/sharedStrings.xml')]

def range_checked(area, max_cells=4096):
    if not re.fullmatch(r'\$?[A-Za-z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Za-z]{1,3}\$?[1-9][0-9]*)?',area):
        raise ValueError('FINITE_A1_REQUIRED')
    a,b,c,d=range_boundaries(area)
    if not (1<=a<=c<=16384 and 1<=b<=d<=1048576 and (c-a+1)*(d-b+1)<=max_cells):
        raise ValueError('CELL_BUDGET')
    return a,b,c,d

def rows(z, part, stop=None):
    with z.open(part) as f:
        for _, node in ET.iterparse(f,events=('end',),tag=q('s','row'),load_dtd=False,resolve_entities=False,no_network=True):
            if node.getroottree().docinfo.doctype:
                raise ValueError('DTD_UNSUPPORTED')
            number=int(node.get('r'))
            if stop and number>stop:
                break
            yield number,node
            node.clear()
            while node.getprevious() is not None:
                del node.getparent()[0]

def read_cell(node, strings, formats, epoch):
    kind=node.get('t','n')
    fmt=int(node.get('s','0'))
    fmt=formats[fmt] if fmt<len(formats) else None
    v=node.findtext('s:v',None,NS)
    formula=node.find('s:f',NS)
    if kind=='s' and v is not None:
        v=strings[int(v)]
    if kind=='inlineStr':
        v=''.join(t.text or '' for t in node.findall('.//s:t',NS))
    if kind=='n' and v is not None and fmt and is_date_format(fmt):
        v=from_excel(float(v),epoch=epoch).isoformat()
        kind='date'
    return {'address':node.get('r'),'type':kind if v is not None else 'empty','format':fmt,
            'value':v if formula is None else None,'formula':None if formula is None else ('='+(formula.text or '')),
            'formula_attributes':None if formula is None else dict(formula.attrib),
            'cached_value':v if formula is not None else None,'recalculated_value':None}

def context(z):
    props=root(z,'xl/workbook.xml').find('s:workbookPr',NS)
    epoch=MAC_EPOCH if props is not None and props.get('date1904') in {'true','1'} else WINDOWS_EPOCH
    return shared(z),cell_formats(z),epoch

def xlsx_range(path,sheet,area):
    c1,r1,c2,r2=range_checked(area)
    with package(path) as z:
        ctx=context(z)
        part=worksheet(z,sheet)
        result={}
        for i,row in rows(z,part,r2):
            if i<r1:
                continue
            for cell in row.findall('s:c',NS):
                a=cell.get('r')
                _,col=coordinate_to_tuple(a)
                if c1<=col<=c2:
                    result[a]=read_cell(cell,*ctx)
        return {'sheet':sheet,'part':part,'range':area,'cells':[result.get(a,{'address':a,'type':'empty','value':None}) for i in range(r1,r2+1) for c in range(c1,c2+1) for a in [get_column_letter(c)+str(i)]]}

def xlsx_layout(path,sheet):
    """Explicit full metadata pass for one sheet; row contents are streamed then freed."""
    with package(path) as z:
        part=worksheet(z,sheet)
        fields={'mergeCell':'ref','col':None,'row':None,'autoFilter':'ref','dataValidation':'sqref','conditionalFormatting':'sqref','sheetProtection':None,'dimension':'ref'}
        result={k:[] for k in fields}
        with z.open(part) as f:
            for _,node in ET.iterparse(f,events=('end',),load_dtd=False,resolve_entities=False,no_network=True):
                name=ET.QName(node).localname
                if node.getroottree().docinfo.doctype:
                    raise ValueError('DTD_UNSUPPORTED')
                if name in fields and (name!='row' or node.get('hidden') in {'true','1'}):
                    result[name].append(node.get(fields[name]) if fields[name] else dict(node.attrib))
                    if len(result[name])>8192: raise ValueError('LAYOUT_BUDGET')
                node.clear()
                while node.getprevious() is not None: del node.getparent()[0]
        links=relations(z,part)
        charts=[]
        for d in links.values():
            if d['type']!='drawing' or not d['available']: continue
            for child in relations(z,d['target']).values():
                if child['type']=='chart' and child['available']:
                    charts.append({'part':child['target'],'source_formulas':root(z,child['target']).xpath('//c:f/text()',namespaces=NS)})
        return {'sheet':sheet,'part':part,'layout':result,'links':links,'charts':charts}

def numeric_query(path,sheet,area,*,key_column=None,key_value=None,cancel=None):
    """Single numeric column, optional equality predicate; never silently drops errors/formulas."""
    a,r1,b,r2=range_checked(area,1048576)
    if a!=b or (key_column is not None and not (1<=key_column<=16384)): raise ValueError('COLUMN_REQUIRED')
    count=seen=0
    total=Decimal(0)
    minimum=maximum=None
    with package(path) as z:
        part=worksheet(z,sheet);ctx=context(z)
        for i,row in rows(z,part,r2):
            if cancel and cancel(): raise InterruptedError(f'cancelled before row {i}; no aggregate published')
            if i<r1: continue
            seen+=1
            rowcells={coordinate_to_tuple(c.get('r'))[1]:c for c in row.findall('s:c',NS)}
            if key_column is not None:
                key=rowcells.get(key_column)
                if key is None: continue
                data=read_cell(key,*ctx)
                if data['formula'] or data['type']=='e': raise ValueError('PREDICATE_UNRESOLVED')
                if data['value']!=str(key_value): continue
            if a not in rowcells: continue
            cell=read_cell(rowcells[a],*ctx)
            if cell['formula'] or cell['type'] not in {'n','empty'}: raise ValueError('NON_NUMERIC_OR_UNVERIFIED_FORMULA')
            if cell['value'] is None: continue
            v=Decimal(cell['value'])
            if not v.is_finite(): raise ValueError('NONFINITE')
            total+=v;count+=1
            minimum=v if minimum is None else min(minimum,v)
            maximum=v if maximum is None else max(maximum,v)
    return {'sheet':sheet,'range':area,'rows_present':seen,'requested_rows':r2-r1+1,'numeric_count':count,'sum':str(total),
            'minimum':None if minimum is None else str(minimum),'maximum':None if maximum is None else str(maximum),
            'mean':str(total/count) if count else None, 'blank_policy':'skip', 'status':'COMPLETE'}

def formula_dependencies(formula,sheet):
    out=[]
    for token in Tokenizer(formula).items:
        if token.type=='OPERAND' and token.subtype=='RANGE':
            parts=token.value.rsplit('!',1)
            target,addr=(sheet,parts[0]) if len(parts)==1 else (parts[0].strip("'").replace("''","'"),parts[1])
            try: range_checked(addr)
            except ValueError: out.append({'unresolved':token.value});continue
            if '[' in target or ']' in target or ':' in target: out.append({'unresolved':token.value});continue
            out.append({'sheet':target,'range':addr})
    return out

def recalc_single_sum(path,sheet,address):
    entry=xlsx_range(path,sheet,address)['cells']
    if len(entry)!=1: raise ValueError('SINGLE_CELL_REQUIRED')
    cell=entry[0]
    formula=cell.get('formula') or ''
    # Recompute one specified reference-only SUM. No macros, functions or formula evaluation engine.
    if not re.fullmatch(r"=SUM\(((?:'(?:[^']|'')+'|[A-Za-z0-9_ ]+)!)?\$?[A-Z]{1,3}\$?[1-9][0-9]*(:\$?[A-Z]{1,3}\$?[1-9][0-9]*)?\)",formula,re.I):
        raise ValueError('FORMULA_UNSUPPORTED')
    deps=formula_dependencies(formula,sheet)
    if len(deps)!=1 or 'unresolved' in deps[0]: raise ValueError('DEPENDENCY_UNRESOLVED')
    dep=deps[0]; cells=xlsx_range(path,dep['sheet'],dep['range'])['cells']
    if any(c.get('formula') or c['type'] not in {'n','empty'} for c in cells): raise ValueError('DEPENDENCY_UNRESOLVED')
    total=sum((Decimal(c['value']) for c in cells if c.get('value') is not None),Decimal(0))
    return {**cell,'sheet':sheet,'dependencies':deps,'recalculated_value':str(total),'engine':'bounded-decimal-SUM/v1',
            'cache_agrees':None if cell['cached_value'] is None else Decimal(cell['cached_value'])==total}

def copy_numeric_edit(source,destination,sheet,address,value,*,approved):
    """Caller passes a gate result and an unused, managed destination. Never modifies the mounted source."""
    if not approved: raise PermissionError('COPY_EDIT_REQUIRES_GRANT')
    val=Decimal(str(value))
    if not val.is_finite() or len(str(val))>80: raise ValueError('UNSUPPORTED_NUMBER')
    c,r,cc,rr=range_checked(address)
    if (c,r)!=(cc,rr): raise ValueError('SINGLE_CELL_REQUIRED')
    address=get_column_letter(c)+str(r)
    src=Path(source); dest=Path(destination)
    if dest.exists() or src.resolve()==dest.resolve(): raise FileExistsError(dest)
    temp=None
    try:
        with package(src) as z:
            names=z.namelist(); sheets={s['part'] for s in catalog(z)}
            if any(any(x in n.lower() for x in ['vbaproject','activex','oleobject','externallinks','querytables','connections.xml','_xmlsignatures','embeddings/','pivot','/charts/']) for n in names):
                raise ValueError('EDIT_FEATURE_HOLD')
            if any(any(e.get('TargetMode')=='External' for e in root(z,n)) for n in names if n.endswith('.rels')):
                raise ValueError('EDIT_EXTERNAL_HOLD')
            selected=worksheet(z,sheet)
            with NamedTemporaryFile(dir=dest.parent,delete=False) as tmp: temp=Path(tmp.name)
            changed=[]
            with ZipFile(temp,'w') as out:
                for info in z.infolist():
                    n=info.filename; data=z.read(n)
                    if n in sheets:
                        tree=checked_xml(data); modified=False
                        if n==selected:
                            cells=tree.xpath('//s:c[@r=$address]',namespaces=NS,address=address)
                            if len(cells)!=1 or cells[0].get('t','n')!='n' or cells[0].find('s:f',NS) is not None:
                                raise ValueError('EXISTING_NUMERIC_INPUT_REQUIRED')
                            target=cells[0].find('s:v',NS)
                            if target is None: raise ValueError('EXISTING_NUMERIC_INPUT_REQUIRED')
                            before=target.text;target.text=str(val); modified=True
                        for formula in tree.xpath('//s:c/s:f',namespaces=NS):
                            # Editing a copy may cause a user's spreadsheet app to recalculate on open.
                            # The reference writer admits only local SUM ranges or ABS of a literal.
                            expr=formula.text or ''
                            if formula.attrib or not (re.fullmatch(r"SUM\(((?:'(?:[^']|'')+'|[A-Za-z0-9_ ]+)!)?\$?[A-Z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Z]{1,3}\$?[1-9][0-9]*)?\)",expr,re.I) or re.fullmatch(r'ABS\(-?\d+(?:\.\d+)?\)',expr,re.I)):
                                raise ValueError('UNSUPPORTED_FORMULA_IN_EDIT_COPY')
                            if '[' in expr or ']' in expr:raise ValueError('EXTERNAL_FORMULA_IN_EDIT_COPY')
                        for f in tree.xpath('//s:c[s:f]/s:v',namespaces=NS): f.getparent().remove(f);modified=True
                        if modified: data=ET.tostring(tree,encoding='UTF-8');changed.append(n)
                    out.writestr(info,data)
        verify=xlsx_range(temp,sheet,address)['cells'][0]['value']
        if Decimal(verify)!=val: raise ValueError('COPY_VERIFY_FAILED')
        os.link(temp,dest)
        return {'sheet':sheet,'cell':address,'before':before,'after':verify,'changed_parts':changed,
                'cached_formulas':'invalidated; dependent charts may retain display caches; original retained'}
    finally:
        if temp: temp.unlink(missing_ok=True)

def _word_objects(z,part):
    tree=root(z,part);links=relations(z,part); object_tree=tree.getroottree()
    groups={'p','tbl','drawing','footnote','endnote','comment','ins','del','sectPr','lastRenderedPageBreak','br','footnoteReference','endnoteReference','commentRangeStart','commentRangeEnd'}
    for node in tree.iter():
        if not isinstance(node.tag,str): continue
        tag=ET.QName(node)
        if tag.namespace!=NS['w'] or tag.localname not in groups: continue
        name=tag.localname
        if name=='br' and node.get(q('w','type'))!='page':continue
        key=object_tree.getelementpath(node)
        ancestors=[ET.QName(x).localname for x in node.iterancestors()]
        out={'part':part,'object_id':key,'kind':name,'native_id':node.get(q('w','id')),'container_revision':next((n for n in ancestors if n in {'ins','del'}),None)}
        if name in {'p','ins','del','comment','footnote','endnote'}:
            text_nodes=node.xpath('.//w:t|.//w:delText',namespaces=NS)
            out['runs']=[{'text':t.text or '','revision':next((ET.QName(a).localname for a in t.iterancestors() if a.tag in {q('w','ins'),q('w','del')}),None)} for t in text_nodes]
            style=node.find('w:pPr/w:pStyle',NS)
            if style is not None:out['style_id']=style.get(q('w','val'))
        if name=='tbl':
            out['rows']=[[''.join(cell.xpath('.//w:t/text()',namespaces=NS)) for cell in row.findall('w:tc',NS)] for row in node.findall('w:tr',NS)]
        if name=='drawing':
            out['media']=[links.get(i,{'available':False}) for i in node.xpath('.//a:blip/@r:embed|.//a:blip/@r:link',namespaces=NS)]
        if name=='sectPr':out['page_size']=[dict(s.attrib) for s in node.findall('w:pgSz',NS)]
        yield out

def _presentation_objects(z,part):
    tree=root(z,part); links=relations(z,part)
    for node in tree.xpath('//p:sp|//p:pic|//p:graphicFrame|//p:grpSp|//p:cxnSp',namespaces=NS):
        ident=node.xpath('./*/p:cNvPr',namespaces=NS)
        if not ident:continue
        ident=ident[0]; tag=ET.QName(node).localname
        out={'part':part,'object_id':ident.get('id'),'name':ident.get('name'),'kind':tag,
             'parent_groups':[a.xpath('./p:nvGrpSpPr/p:cNvPr/@id',namespaces=NS)[0] for a in node.iterancestors(q('p','grpSp'))],
             'text':[] if tag=='grpSp' else node.xpath('.//a:t/text()',namespaces=NS)}
        xform=node.xpath('./p:spPr/a:xfrm|./p:grpSpPr/a:xfrm|./p:xfrm',namespaces=NS)
        if xform:out['local_emu']={ET.QName(n).localname:dict(n.attrib) for n in xform[0]}
        if tag!='grpSp':
            out['links']=[links.get(r,{'available':False}) for r in node.xpath('.//a:blip/@r:embed|.//a:blip/@r:link|.//c:chart/@r:id',namespaces=NS)]
            for link in out['links']:
                if link.get('type')=='chart' and link['available']:
                    chart=root(z,link['target'])
                    out['chart']={'formulas':chart.xpath('//c:f/text()',namespaces=NS),'embedded':relations(z,link['target'])}
        yield out

def doc_parts(z):
    paths=['word/document.xml']
    for r in relations(z,paths[0]).values():
        if r['type'] in {'header','footer','comments','footnotes','endnotes'} and r['available']:paths.append(r['target'])
    return paths

def slides(z):
    p='ppt/presentation.xml'; rel=relations(z,p);tree=root(z,p)
    return [rel[n.get(q('r','id'))]['target'] for n in tree.findall('p:sldIdLst/p:sldId',NS)]

def office_objects(path,part):
    with package(path) as z:
        if 'word/document.xml' in z.namelist() and part in doc_parts(z): yield from _word_objects(z,part)
        elif 'ppt/presentation.xml' in z.namelist() and part in slides(z): yield from _presentation_objects(z,part)
        else:raise ValueError('PART_UNAVAILABLE')

def csv_page(path,start,limit,*,encoding='utf-8-sig',delimiter=','):
    if start<1 or limit<1 or limit>128 or len(delimiter)!=1: raise ValueError('INVALID_CSV_WINDOW')
    with open(path,encoding=encoding,newline='') as f:
        reader=csv.reader(f,delimiter=delimiter,strict=True); data=[]
        for i,row in enumerate(reader,1):
            if i<start: continue
            if i>=start+limit: return {'records':data,'next':i}
            data.append({'record':i,'physical_end_line':reader.line_num,'fields':row})
        return {'records':data,'next':None}

def office_preview(path):
    if Path(path).suffix.lower()=='.csv': return csv_page(path,1,5)
    with package(path) as z:
        n=z.namelist()
        if 'xl/workbook.xml' in n:
            workbook=root(z,'xl/workbook.xml')
            return {'format':'xlsx','sheets':catalog(z),'named_ranges':[{'name':e.get('name'),'expression':e.text} for e in workbook.findall('s:definedNames/s:definedName',NS)][:128],
                    'feature_parts':[p for p in n if any(x in p.lower() for x in ('externallink','vbaproject','pivot','querytable','/charts/','/tables/'))][:128]}
        if 'word/document.xml' in n:
            parts=doc_parts(z)
            return {'format':'docx','parts':parts,'head':_head(_word_objects(z,parts[0]),5),'page_evidence':'layout renderer required'}
        if 'ppt/presentation.xml' in n:
            ss=slides(z);return {'format':'pptx','slide_count':len(ss),'slides':ss,'head':_head(_presentation_objects(z,ss[0]),5) if ss else []}
        raise ValueError('FORMAT_UNSUPPORTED')

def _head(it,n):
    from itertools import islice
    return list(islice(it,n))

def office_read(path,locator):
    if 'sheet' in locator:return xlsx_range(path,locator['sheet'],locator['range'])
    if 'start' in locator:return csv_page(path,locator['start'],locator.get('limit',5),encoding=locator.get('encoding','utf-8-sig'),delimiter=locator.get('delimiter',','))
    for o in office_objects(path,locator['part']):
        if o['object_id']==locator['object_id']:return o
    raise KeyError('OBJECT_ABSENT')

def slide_notes(path,part):
    with package(path) as z:
        if part not in slides(z): raise ValueError('SLIDE_ABSENT')
        r=next((r for r in relations(z,part).values() if r['type']=='notesSlide'),None)
        if not r:return {'status':'NO_NOTES_PART'}
        if not r['available']:return {'status':'MISSING_DEPENDENCY'}
        return {'part':r['target'],'body':root(z,r['target']).xpath('//p:sp[p:nvSpPr/p:nvPr/p:ph[@type="body"]]//a:t/text()',namespaces=NS)}

def csv_numeric_query(path,*,column,where_column=None,equals=None,encoding='utf-8-sig',delimiter=',',nulls=('',),cancel=None):
    """Header-based exact comparison and Decimal aggregation, all logical records or no result."""
    if Path(path).stat().st_size>384*1024**2:raise ValueError('CSV_BUDGET')
    with open(path,encoding=encoding,newline='') as f:
        reader=csv.reader(f,delimiter=delimiter,strict=True)
        h=next(reader)
        if len(h)!=len(set(h)) or column not in h or (where_column is not None and where_column not in h):
            raise ValueError('AMBIGUOUS_HEADER')
        ci=h.index(column); wi=h.index(where_column) if where_column is not None else None
        total=Decimal(0);count=seen=0
        for row in reader:
            seen+=1
            if cancel and cancel():raise InterruptedError('CSV_CANCELLED')
            if len(row)!=len(h):raise ValueError('CSV_WIDTH_MISMATCH')
            if wi is not None and row[wi]!=equals:continue
            if row[ci] in nulls:continue
            value=Decimal(row[ci])
            if not value.is_finite():raise ValueError('NONFINITE')
            total+=value;count+=1
    return {'rows_scanned':seen,'count':count,'sum':str(total),'mean':str(total/count) if count else None}

def objects_page(path,part,*,offset=0,limit=24):
    from itertools import islice
    if not (0<=offset<=100000 and 1<=limit<=128):raise ValueError('INVALID_OBJECT_WINDOW')
    it=office_objects(path,part)
    try:items=list(islice(it,offset,offset+limit+1))
    finally:it.close()
    return {'part':part,'offset':offset,'items':items[:limit],'next':offset+limit if len(items)>limit else None}


def xlsx_grid_preview(path,sheet,area):
    """Derived visible-cell grid PNG. Not an Excel print/layout renderer or chart renderer."""
    from io import BytesIO
    from PIL import Image, ImageDraw
    c1,r1,c2,r2=range_checked(area,240)
    if c2-c1>9 or r2-r1>23:raise ValueError('GRID_WINDOW')
    metadata=xlsx_layout(path,sheet)['layout']
    hidden_rows={int(x['r']) for x in metadata['row']}
    hidden_cols={c for c in range(c1,c2+1) if any(int(x['min'])<=c<=int(x['max']) and x.get('hidden') in ('1','true') for x in metadata['col'])}
    cols=[c for c in range(c1,c2+1) if c not in hidden_cols]; rs=[i for i in range(r1,r2+1) if i not in hidden_rows]
    data={v['address']:v for v in xlsx_range(path,sheet,area)['cells']}
    W,H=140,30
    im=Image.new('RGB',(max(1,len(cols))*W+52,(len(rs)+2)*H+1),'white');draw=ImageDraw.Draw(im)
    draw.text((6,6),f'{sheet}  {area}  |  visible cell grid',fill='#172c40')
    for j,c in enumerate(cols):draw.text((55+j*W,H+6),get_column_letter(c),fill='#263b50')
    merged=[range_boundaries(m) for m in metadata['mergeCell']]
    for i,row in enumerate(rs):
        draw.text((6,(i+2)*H+6),str(row),fill='#263b50')
        for j,c in enumerate(cols):
            area_merge=next((m for m in merged if m[0]<=c<=m[2] and m[1]<=row<=m[3]),None)
            if area_merge and (c,row)!=area_merge[:2]:continue
            xmax=52+(j+1)*W;ymax=(i+3)*H
            if area_merge:
                xmax=52+(1+max(k for k,v in enumerate(cols) if c<=v<=area_merge[2]))*W
                ymax=(3+max(k for k,v in enumerate(rs) if row<=v<=area_merge[3]))*H
            x=52+j*W;y=(i+2)*H;draw.rectangle((x,y,xmax,ymax),outline='#a8b6c1')
            cell=data[get_column_letter(c)+str(row)]
            text=cell.get('value') or cell.get('cached_value') or ''
            if cell.get('formula'):text='cache: '+str(text)
            draw.text((x+3,y+6),str(text)[:max(1,(xmax-x)//7-2)],fill='#172c40')
    buf=BytesIO();im.save(buf,format='PNG');return buf.getvalue()
