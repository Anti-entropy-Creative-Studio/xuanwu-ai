"""Offline bounded numeric fact reader for XBRL 2.1 and one Inline XBRL numeric transform."""
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import re
from lxml import etree as ET
from .office_native import checked_xml

X='http://www.xbrl.org/2003/instance'
D='http://xbrl.org/2006/xbrldi'
IX='http://www.xbrl.org/2013/inlineXBRL'
I='http://www.w3.org/2001/XMLSchema-instance'
TRANSFORM='http://www.xbrl.org/inlineXBRL/transformation/2020-02-12'

def canonical(node, name):
    if not name: raise ValueError('MISSING_QNAME')
    p,sep,local=name.partition(':')
    namespace=node.nsmap.get(p if sep else None)
    if not namespace:raise ValueError('UNKNOWN_NAMESPACE')
    return '{%s}%s' % (namespace,local if sep else p)

class Filing:
    def __init__(self, raw, *, version=None):
        if len(raw)>24*1024**2:raise ValueError('FILING_SIZE_BUDGET')
        self.version=version or sha256(raw).hexdigest(); self.root=checked_xml(raw)
        self.by_id={}
        for node in self.root.iter():
            ident=node.get('id')
            if ident:
                if ident in self.by_id:raise ValueError('AMBIGUOUS_ID')
                self.by_id[ident]=node

    def fact(self, ident):
        n=self.by_id[ident]
        if n.get('contextRef') is None:raise ValueError('NOT_FACT')
        context_id=n.get('contextRef');unit_id=n.get('unitRef')
        ctx=self.by_id.get(context_id); unit=self.by_id.get(unit_id)
        if ctx is None or ctx.tag!='{%s}context'%X or unit is None or unit.tag!='{%s}unit'%X:
            raise ValueError('NUMERIC_CONTEXT_OR_UNIT_MISSING')
        entity=ctx.find('.//{%s}identifier'%X);period=ctx.find('{%s}period'%X)
        if entity is None or period is None:raise ValueError('CONTEXT_UNRESOLVED')
        dates = {ET.QName(child).localname: (child.text or '').strip() for child in period}
        if (not (entity.text or '').strip() or not entity.get('scheme') or len(dates) != len(period)
                or set(dates) not in ({'instant'}, {'startDate', 'endDate'}) or not all(dates.values())):
            raise ValueError('CONTEXT_UNRESOLVED')
        dimensions=[]
        for m in ctx.iter():
            if m.tag=='{%s}typedMember'%D:raise ValueError('TYPED_DIMENSION_REQUIRES_DTS')
            if m.tag=='{%s}explicitMember'%D:
                dimensions.append((canonical(m,m.get('dimension')),canonical(m,m.text)))
            if m.tag in {'{%s}scenario'%X,'{%s}segment'%X} and any(c.tag not in {'{%s}explicitMember'%D,'{%s}typedMember'%D} for c in m):
                raise ValueError('NON_DIMENSIONAL_CONTEXT_UNSUPPORTED')
        measures=[canonical(m,m.text) for m in unit.findall('{%s}measure'%X)]
        if len(measures)!=1:raise ValueError('COMPLEX_UNIT_REQUIRES_DTS')
        if n.get('{%s}nil'%I) in {'true','1'}:raise ValueError('NIL_FACT')
        inline=n.tag=='{%s}nonFraction'%IX
        if n.tag.startswith('{'+IX+'}') and not inline:raise ValueError('INLINE_TYPE_UNSUPPORTED')
        if n.get('continuedAt') or len(n):raise ValueError('COMPOSITE_FACT_UNSUPPORTED')
        content=(n.text or '').strip();scale=int(n.get('scale','0'))
        if abs(scale)>18:raise ValueError('SCALE_RANGE')
        if inline:
            if n.get('format') and canonical(n,n.get('format'))!='{%s}num-dot-decimal'%TRANSFORM:
                raise ValueError('NUMERIC_TRANSFORM_UNSUPPORTED')
            if not re.fullmatch(r'(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?',content):
                raise ValueError('NUMERIC_LEXICAL_FORM')
            numeric=Decimal(content.replace(',','')).scaleb(scale)
            if n.get('sign') not in (None,'-'):raise ValueError('UNKNOWN_SIGN')
            if n.get('sign')=='-':numeric=-numeric
        else:
            numeric=Decimal(content)
        if not numeric.is_finite():raise ValueError('NONFINITE')
        return {'version_sha256':self.version,'object_id':ident,'concept':canonical(n,n.get('name')) if inline else n.tag,
                'context_id':context_id,'entity':[entity.get('scheme'),entity.text],
                'period':dates,'dimensions':sorted(dimensions),
                'unit_ref':unit_id,'unit':measures[0],'decimals':n.get('decimals'),'lexical':content,
                'scale':scale,'sign':n.get('sign'),'value':format(numeric,'f'),'source':'inline' if inline else 'instance'}
