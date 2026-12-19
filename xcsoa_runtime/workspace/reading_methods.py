"""Selective, scope-bound projection of the R01.1 Reading Skill into a normal READ."""
from functools import lru_cache
from pathlib import Path

SKILL_NAME = 'xuanwu-disciplinary-reading'
EDITION = 'R01.1-2026-12-03'
DOMAIN = 'reading-method'
ROOT = Path(__file__).with_name('disciplinary_reading')
PROFILES = (
    'common', 'math', 'experiment', 'systems', 'dsp', 'electronics', 'protocol',
    'textbook', 'sop', 'history', 'literature', 'visual-art', 'music', 'design-space',
    'film-animation', 'games', 'philosophy', 'social-cultural', 'behavioral-measurement',
    'education-outcomes',
)
# Operation names refer to the finite native program's schema. The selected
# profile supplies the disciplinary judgment; containers only constrain reads.
RECIPES = {
    'source': ('preview', 'read', '定位当前版本的原生对象，按需补前置条件、来源、反例。'),
    'pdf': ('find', 'read', 'objects', 'render', '文字足够即停；图形论断需回到指定页、局部、图注及相关文字，分开图像和转录。'),
    'workbook': ('preview', 'read', 'aggregate', 'recalculate', '绑定表、范围、筛选及单位；计算走原生程序，单列公式、缓存及重算值。'),
    'filing': ('read', '绑定 fact、报告期、实体、币种、缩放、单位与相关附注；口径不齐时保留缺口。'),
    'score': ('read', '只查 divisions 读取 attributes；跨声部结论还需 staff、voice、backup、时值及相邻事件。'),
    'office': ('preview', 'read', '读节/段或幻灯片、表格、对象及必要脚注；区分正文、修订、批注和版面。'),
}
PURPOSES = {
    'locate': 'Give the exact source edition, locator, value and applicable unit or condition. Stop once sufficient.',
    'verify': 'Read the claim and the original object that could contradict it. Preserve the competing reading or gap.',
    'compare': 'Identify both objects, editions, units and comparison conditions. Read each side before interpreting differences.',
    'teach': 'Read the definition, its conditions and one discriminating example. Distinguish explanation from learner performance.',
    'review': 'Define the expected coverage from source sections and appendices. For work spanning calls, use MAP nodes and named Work Memory editions for conclusions and unresolved objects.',
}


@lru_cache(maxsize=len(PROFILES))
def method_text(profile):
    if profile not in PROFILES:
        raise ValueError('READING_PROFILE_UNKNOWN')
    path = ROOT / 'SKILL.md' if profile == 'common' else ROOT / 'profiles' / (profile + '.md')
    return path.read_text(encoding='utf-8')


class _ReadingMethods:
    def __init__(self, sources, authorize_method):
        self.sources = sources
        self.authorize_method = authorize_method

    def authorize(self, ctx, phase):
        self.sources.require(ctx, 'READ')
        return self.authorize_method is not None and self.authorize_method(ctx) is True

    def validate_anchor(self, ctx, anchor):
        return (anchor.get('source_ref') == DOMAIN and type(anchor.get('version')) is int
                and anchor['version'] == 1 and anchor.get('edition') == EDITION
                and anchor.get('profile') in PROFILES and self.authorize(ctx, 'invoke'))

    def read(self, ctx, args, work):
        profile, genre, purpose = args['profile'], args['format'], args['purpose']
        operations, check = RECIPES[genre][:-1], RECIPES[genre][-1]
        anchor = dict(source_ref=DOMAIN, version=1, edition=EDITION, profile=profile)
        return dict(status='FOUND', skill=SKILL_NAME, edition=EDITION, profile=profile,
                    purpose=purpose, format=genre, method=method_text(profile),
                    obligation=PURPOSES[purpose], evidence_check=check, native_tool_ref='read-native-document',
                    operations=list(operations), _dependencies=[anchor])

    def validate(self, ctx, args, work, result, output_type):
        if output_type != 'ReadingMethod' or result.get('status') != 'FOUND':
            raise ValueError('READING_METHOD_RESULT')
        anchor, = result['_dependencies']
        if (not self.validate_anchor(ctx, anchor) or anchor['profile'] != args['profile']
                or result.get('profile') != args['profile'] or result.get('edition') != EDITION
                or result.get('format') != args['format'] or result.get('purpose') != args['purpose']
                or result.get('method') != method_text(args['profile'])):
            raise ValueError('READING_METHOD_CHANGED')
        return dict(domain_outcome='FOUND', dependency_eligible=True)


def register_reading_method(sources, registry, journal, *, authorize_method=None):
    """Host binds an evaluation scope or an authorized exact active L4 revision."""
    ports = _ReadingMethods(sources, authorize_method)
    sources.bind_result_domain(DOMAIN, ports.validate_anchor)
    return registry.register_read(
        tool_key='document.read_method', tool_ref='read-document-method',
        description=('专业阅读方法 Reading Skill。按当前目的、文体和会改变答案的证据选择一张卡。'
                     '已知值、页、单元格、定义直接 read-native-document，无需方法调用。'
                     '核验方法选 experiment，工程对照 systems，证明 math，声学 dsp，器件 electronics，'
                     '规范 protocol，教学 textbook，内部条款 sop，史料 history，叙事 literature，'
                     '作品 visual-art，声部 music，图纸 design-space，镜头 film-animation，状态游戏 games，'
                     '论证 philosophy，田野编码 social-cultural，量表 behavioral-measurement，'
                     '保持或迁移 education-outcomes；复杂全篇可选 common。按需发现原生工具及读取能力。'
                     '跨章工作在原 MAP 按证据义务分段，Work Memory 保存有版次和定位的成果。'),
        argument_contract={'profile':'str', 'purpose':'str', 'format':'str'},
        argument_enums={'profile':PROFILES, 'purpose':tuple(PURPOSES), 'format':tuple(RECIPES)},
        descriptor_version='v3', input_type='ReadingPurpose', output_type='ReadingMethod',
        output_aliases=('Reading Skill', 'evidence obligations'), handler=ports.read,
        authorize=ports.authorize, dependencies=(sources.require, ports.validate_anchor),
        result_validator=ports.validate, result_contract=dict(contract_id='document.reading_method',
        version=1, output_type='ReadingMethod'))
