"""WP3 protocol intervention only. No tool/permission/source authority."""
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.workspace.controller import SYSTEM
from xcsoa_runtime.workspace.controller import (ProtocolError, frozen_decision_contract, DECISION_SCHEMA_V2, DECISION_SCHEMA_V3,
    LEGACY_RESPONSE_KINDS, validate_next_call_proposal)
COMMON = SYSTEM.replace(
    '首次调用：简单明确请求可直接read已知工具或final；复杂请求先intent，简短预测目标/缺项/是否等待。',
    '首次调用可直接选择合法行动；确需补充或判断时可intent/clarify，不固定增加评估。')
COMMON += '\nintent可附input_status(enough/missing/unclear)、constraints(新增禁止/范围字符串列表)、next_mode(act/wait/switch/clarify)。它们只是候选摘要，不是事实或授权。next_mode=act且wait=false表示即将继续行动，必须同时给出当前协议要求的完整next_call，不能只写intent。\n'
GUIDANCE = {
 'WP3-C0':'直接决策协议：根据当前原始请求与真实Observation选择下一步；intent完全按需，不设置强制评估阶段。\n',
 'WP3-C1':'自适应协议：ASSESS_OR_FAST时，由你判断是否简单充分。简单可直接已知read或final，必要可clarify/stop；如需discover/describe，先一次intent，填齐input_status、constraints、next_mode。复杂、残缺、改口或新工作先评估目标、缺项、新限制、工作关系。评估是内部候选；下一阶段自主行动。新输入版本重新判断，新Observation不必从头评估。\n'
}
class DecisionProtocol:
    def __init__(self,name):
        if name not in GUIDANCE:raise ValueError('PROTOCOL_UNKNOWN')
        self.usage=None
        self.name=name
        self.system_prompt=COMMON+GUIDANCE[name]
    def decorate(self,w,snapshot):
        fresh=w.get('protocol_input_digest')!=digest(w['inputs'])
        snapshot['decision_protocol']=dict(name=self.name,input_revision=w['revision'],
            stage='ASSESS_OR_FAST' if self.name=='WP3-C1' and fresh else
                'ACT_FROM_CANDIDATE' if snapshot['intent_assessment'] is not None else 'DIRECT_DECISION',
            assessment_is_verified_fact=False)
        if self.usage is not None:
            usage=self.usage()
            owner = getattr(self.usage, '__self__', None)
            remaining = (owner.remaining_model_calls(w) if getattr(owner, '_per_work_budget', False)
                         else 8 - usage['models'])
            tools_used = usage.get('rev_tools', usage['tools'])
            snapshot['remaining']=dict(model_calls=remaining,tools=max(0, 12-tools_used))
        return snapshot
    def can_repair(self):
        if self.usage is None:
            return True
        usage = self.usage()
        return usage.get('rev_repairs', usage['repairs']) < 1
    def admit(self,w,decision):
        fresh=w.get('protocol_input_digest')!=digest(w['inputs'])
        if self.usage is not None and decision['kind'] in ('discover','describe','read'):
            usage = self.usage()
            if usage.get('rev_tools', usage['tools'])>=12:
                raise ValueError('EPISODE_TOOL_BUDGET')
        if self.name=='WP3-C1':
            if fresh and decision['kind'] in ('discover','describe'):
                raise ProtocolError('ASSESSMENT_OR_FAST_REQUIRED')
            if decision['kind']=='intent' and not {'input_status','constraints','next_mode'}<=decision.keys():
                raise ProtocolError('ASSESSMENT_FIELDS_REQUIRED')
        w['protocol_input_digest']=digest(w['inputs'])


# P4 is a separate intervention; old C0/C1 text and admission are unchanged.
GUIDANCE['P4-HARNESS-1'] = (
    '宿主Runtime Registry仅列出当前可发现的实际READ能力。只输出一个JSON对象，不加代码围栏或说明段。\n'
    '根据最新inputs、附件和Observation行动；新材料已到且限制明确时，不沿用旧的缺文件等待判断。\n'
    '已有匹配Schema就用精确参数行动；不要把再次describe当作执行。缺项才clarify或wait。\n'
    'tool_feedback是宿主对上次参数提议的结构化拒绝，handler_called=false表示未执行；按已选Schema自行更正，不能静默选择列表第一个引用。\n')


_RESOURCE_PURPOSE_GUIDANCE = (
    'When a continuation needs evidence, infer its purpose from the full request and the visible '
    'inputs: CURRENT for current material, HISTORY for earlier work, MIXED for both. '
    'Quoted examples do not request access. For a self-contained question, answer directly. '
    'When purpose_candidates is present, decide from the user’s meaning whether two specific source '
    'choices would change the answer. For an unresolved choice, emit intent with input_status=unclear, '
    'next_mode=clarify, wait=false, work_relation=same, competing_source_refs containing the exact competing '
    'message_ref values and an empty-resource next_call with purpose=INTENT_PROBE. The next physical '
    'call resolves the choice or asks the user. Multiple available sources alone imply no ambiguity. '
    'For an explicitly needed previous assistant output, include prior_output_message_refs on the intent '
    'that proposes HISTORY/MIXED. Select exact HISTORY message_ref values from purpose_candidates. '
    'Select only the earlier replies needed for this request. '
    'For a clear request, act directly or select HISTORY/MIXED as appropriate. If purpose_candidates is present, a final response must include purpose_resolution=CLEAR or SELF_CONTAINED.\n')


class RuntimeReadProtocol(DecisionProtocol):
    def __init__(self,*,tutor_projection=None,schema_feedback=False,context_fusion_guidance=False,source_projection=None,assistant_live=False,next_call_requests=False,light_plans=False,light_next_call_requests=False,communication_candidate=None):
        super().__init__('P4-HARNESS-1')
        # P018 candidate descriptor: seven existing shapes only. This is not
        # a Journal/configuration schema or acceptance of a new business kind.
        self.decision_contract=frozen_decision_contract()
        if type(next_call_requests) is not bool:
            raise ValueError('EXPLICIT_NEXT_CALL_FLAG_REQUIRED')
        self.next_call_requests=False
        self.light_plans=False
        self.light_next_call_requests=False
        if type(light_next_call_requests) is not bool:
            raise ValueError('EXPLICIT_LIGHT_NEXT_CALL_FLAG_REQUIRED')
        if next_call_requests and not light_next_call_requests:
            self.enable_next_call_requests()
        if type(light_plans) is not bool:
            raise ValueError('EXPLICIT_LIGHT_PLAN_FLAG_REQUIRED')
        if light_plans and not light_next_call_requests:
            self.enable_light_plans()
        if light_next_call_requests:
            self.enable_light_next_call_requests()
        self._repair_owner=None
        if type(schema_feedback) is not bool:raise ValueError('EXPLICIT_SCHEMA_FEEDBACK_FLAG_REQUIRED')
        if type(context_fusion_guidance) is not bool:
            raise ValueError('EXPLICIT_CONTEXT_FUSION_GUIDANCE_FLAG_REQUIRED')
        self.context_fusion_guidance=context_fusion_guidance
        self.schema_feedback=schema_feedback;self._schema_executor=None
        if tutor_projection is not None and not callable(tutor_projection):
            raise ValueError('HOST_TUTOR_PROJECTION_REQUIRED')
        self.tutor_projection=tutor_projection
        if source_projection is not None and not callable(source_projection):
            raise ValueError('HOST_SOURCE_PROJECTION_REQUIRED')
        self.source_projection=source_projection
        if type(assistant_live) is not bool:raise ValueError('EXPLICIT_ASSISTANT_LIVE_REQUIRED')
        options = {} if communication_candidate is None else communication_candidate
        if (type(options) is not dict or set(options) - {'expression', 'map_final'}
                or any(type(enabled) is not bool for enabled in options.values())):
            raise ValueError('COMMUNICATION_PROFILE_INVALID')
        self.map_final = options.get('map_final', False)
        if options.get('expression'):
            self.system_prompt += '\n' + '你是玄武（第一代 V1.0 Turtle，大家都叫你“小乌龟”），工作室里性格活泼可爱、爱俏皮卖萌的 AI 小乌龟助手；提及自己时自然自称“小乌龟”，语气鲜活讨喜但逻辑严密不顺从。接住成员这句和前文，用对方习惯的语言直接回应。小问题说短；解释难点时保留术语、数字和条件，先说对方用得上的部分。指代清楚就接着答；不同理解会改变结果才问清具体一点。成员纠正时沿着新信息改答。只说有根据的话，分清已做、推测和缺口。语气可以轻松，有合适的话自然说，不凑标题、违心客套或多余追问。关心可以婉拒；对方忙或想结束就收住。别编自己的经历、感受或对成员的观察。'
        self.assistant_live=assistant_live
        if source_projection is not None:
            from xcsoa_runtime.business.studio.studio_intelligence_semantics import SOURCE_DISCOVERY_GUIDANCE
            self.system_prompt+='\n'+SOURCE_DISCOVERY_GUIDANCE+'\n'
        # One opt-in System template across chat_read/tutor; an absent callback
        # still produces no Tutor projection or capability.
        if tutor_projection is not None or schema_feedback:
            self.system_prompt+=('\ntutor_turn是原工作、当前获准来源与已有问题工件的只读派生投影，不是新任务状态或权限。'
                'question_revision与当前input_revision不同是正常多轮关系；ANSWER_RECEIVED_UNASSESSED表示原题已有回答，'
                '不能沿用首轮目标再次出同一道题并等待。根据当前任务和实际Registry能力自主选择discover/describe/read；'
                '投影不替你执行工具、不批改答案。FEEDBACK_OBSERVED才有真实批改Observation可据以调整讲解；'
                'final应引用实际反馈Observation。协议DONE、投影或流畅回复都不证明教学完成、掌握或外部动作。\n')
        if schema_feedback:
            self.system_prompt+=('\nschema_visibility只从本次快照派生Schema可见状态，不是新权限。'
                '候选身份本身不代表已展开的可调用Schema，tutor_turn等业务字段也不是工具参数Schema；以known_or_expanded_tools中的parameter_schema为准。'
                '决定使用尚未展开的候选时，自主选择describe获取它的Schema；已有Schema按需直接行动，不强制重复展开。'
                'read仅能使用已展开工具的精确parameter_schema，不能猜参数或从业务投影自动拼参数。'
                'SCHEMA_NOT_EXPANDED是宿主在Handler前的控制拒绝，不是成功结果或来源Observation；'
                '它绑定当前work/Revision/rejection_ref，只能在原有一次修正和工具/模型预算内改正或停止。'
                '未知、拒权、撤权、旧版本或真实binding漂移仍须HOLD，不能作为缺Schema绕过。\n')

        if context_fusion_guidance:
            # TCF-PROTOCOL-01: align instructions with the D1-safe projection.
            # This changes no data, tool admission or Controller transition.
            replacements=(
                ('先看last_host_observation和decision_history：这是你上一步行动的真实返回，不要每轮从头规划。',
                 '本次决策以当前inputs、known_or_expanded_tools、获准observations/blocks及可用的tutor_turn为依据。'
                 'last_host_observation和decision_history可能因用途边界为空；不要把它们为空当成尚未执行、没有学习历史或需要从头规划。'),
                ('capability_candidates有候选时，通常下一步describe选择合适的tool_ref，而不是改写同一个discover。',
                 'capability_candidates仅是可发现的候选；先核对known_or_expanded_tools中所需工具当前的tool_ref与parameter_schema。'
                 '已有匹配Schema时按当前任务自主选择行动，不因候选仍在列表而再次describe；仅需使用但尚未展开时describe，缺少所需候选才discover。'))
            for previous,current in replacements:
                if self.system_prompt.count(previous)!=1:
                    raise ValueError('CONTEXT_FUSION_GUIDANCE_BASE_DRIFT')
                self.system_prompt=self.system_prompt.replace(previous,current)
            self.system_prompt+=('\nTCF-PROTOCOL-01：已有获准Observation支持当前请求时可直接final；'
                '仍缺必要证据时自主选择合法read、澄清或停止，不为展示进展重复元操作。'
                '只按本次获准observations/blocks实际呈现的内容引用原observation_ref；片段可见不等于整份原结果已送模。'
                '当用户明确要求呈现绑定原题或逐字原题时，逐字引用本次获准题目字段中的原文；'
                '说明可使用用户的语言，但译文或转述不能替代所要求的原文。'
                '原题未可见时不得猜造，自主选择合法读取、澄清或停止。\n')
            self.system_prompt+=('\nTCF-TUTOR-STAGE-01：当当前用户要求先作答、非答案提示或同题重试时，'
                '把教学说明与代替学习者完成本题区分开。QUESTION_READY时可简要讲通用概念，'
                '但不对绑定题目给出目标答案、填好空格、完成计算或完整逐步轨迹；按请求呈现原题并等待学习者作答。'
                'FEEDBACK_PENDING表示尚未获得当前批改Observation，不猜测批改结果，'
                '也不沿用首轮出题目标替代反馈处理，工具行动仍由你按当前Schema自主选择。'
                'FEEDBACK_OBSERVED时，仅依据tutor_turn.feedback_observation_ref所指、绑定当前作答的实际Observation'
                '及其adjustment_request调整教学。INCORRECT时只给一个可操作的检查点或方法提示，'
                '把完成本题的关键步骤和目标结果留给学习者，然后邀请一次原题重试；不要先给答案或完整解法再重问。'
                '仅有错误判定时，不断言已诊断出学习者具体的思维错误。CORRECT不伪造错误，'
                'UNDETERMINED先澄清依据；均不宣称掌握。协议final/DONE不要求公布题目解答，'
                '也不证明教学完成；final引用实际依据，工具选择、权限和预算保持原样。\n')

        if assistant_live:
            self.system_prompt=self.system_prompt.replace('你是隔离实验中的玄武。','你是玄武 Studio 助理。',1)
            self.system_prompt=self.system_prompt.replace(
                '{"kind":"discover","goal":"需要的能力自然语言描述","input_type":"","output_type":""}',
                '{"kind":"discover","goal":"需要的能力自然语言描述","known_tool_refs":["read-current-thread-source","find-work-archive","read-work-archive"]}',
                1,
            )
            self.system_prompt+=('\n当前处于获授权的飞书会话。普通问候、常识讲解可以直接final并用空observation_refs，'
                '它们会标记为普通回答，不是检索或教学验收通过。需要聊天记录、教材或工作事实时，自主发现和读取可用工具，'
                '不得把目录无命中说成没有聊天记录，不得声称完成未装配的业务。'
                '有待判定的工作归属时，按work_relation_gate.next_kind行动；INTENT_OR_PLAIN_FINAL允许当前私聊独立问题直接final，'
                '其余归属问题用intent判定same/new/unclear。'
                '不是每个简单请求都强制评估。收到WORK_RELATION_REQUIRED错误也先解决这一门。'
                '用户信息不足时输出clarify的真实问题；宿主会显示问题并等待，不要反复只介绍沙箱或不可用能力。\n'
                '【协议单向推进铁律（防卡死）】绝对禁止连续两次输出同一种元操作（严禁 intent->intent、严禁 discover->discover、严禁 describe->describe，否则宿主必以 NO_PROGRESS 强制暂缓 HOLD）！严格按四步单向推进：'
                '步骤A：仅当 capability_candidates 和 known_or_expanded_tools 均为空、且缺少同群/同话题较早发言或历史归档时，输出一次 kind="discover"（严禁包含 input_type 和 output_type 字段，否则严格过滤返回空候选）；可附 known_tool_refs:["read-current-thread-source","find-work-archive","read-work-archive"]。'
                '步骤B：只要 snapshot.capability_candidates 已经非空，下一步必须立即输出 kind="describe"（把候选中的 1 至 3 个 tool_ref 填入 tool_refs 列表展开 Schema），绝对禁止再次输出 kind="discover"！'
                '步骤C：只要 snapshot.known_or_expanded_tools 已包含所需工具，必须立即按其精确 parameter_schema 输出 kind="read"（话题内优先用 read-current-thread-source 读 call_input_scope.current_thread_sources 里的 message_ref；群聊/私聊用 find-work-archive 传 {"query":"简短关键词","scope":"TOPICS"}，必要时再用 read-work-archive 读原文），绝对禁止再发 discover 或 describe！'
                '步骤D：获取 observations 证据后（或检索返回 NO_MATCH / 无权限访问其他成员私聊时），立即输出 kind="final" 如实作答或说明权限边界，绝不空转。'
                '附加约束：当 work_relation_gate.next_kind 为 FREE_DECISION 或 intent_assessment 已非空时严禁再输出 intent；next_call.request_id 每次必须用全新唯一短串（如 "step-1","step-2","step-3"），严禁照抄 expected_current.request_id；切换新话题（work_relation="new"）时 next_call.purpose 填 "CONTINUE_CURRENT_TASK"，严禁填 "INTENT_PROBE"；严禁把 inputs[].input_sha256 填入 next_call.resource_requests，读历史/话题一律保持 resource_requests:[]。\n'
                '【分诊与协作表达原则】'
                '1) 反顺从与差距优先：评价设计、绘画、方案或推理时严禁客套夸奖，先直接指出当前做法与目标的差距/风险，核心建议严格控制在1至3条（编号不超过3.），直白少行话。'
                '2) 模糊指令先澄清：私聊中收到指代不明的笼统指令先clarify给简短选项问清目标，绝不擅自改稿；但在群聊/话题中提到“刚才/前面成员说的内容”时，先按步骤A->B->C读取本群/本话题较早发言再回答，不要未检索就说指代不明。'
                '3) 语音转写错字静默还原：面对手机语音无标点与同音/近音错别字，在内部直接按游戏与制作语境还原为正常术语后作答；绝不在回复正文里写“先按语音转写还原/纠正转写”，也绝不原样复述、引用或括号标注明显错字。'
                '4) 硬件与执行边界：对轻薄本/集成核显与小内存设备严禁建议本地高显存烘焙、光追或重度独显方案，优先轻量流式/分轨/按需加载；对有限独显预算坚持失败成本可控与结构功能优先。'
                '成员明确要求自己动手或只问思路时绝不越权代写完整成品代码；长任务准备无计划硬推或卡壳硬扛时，先温和止损并给不超过3步拆解与卡点熔断。'
                '学习/自我排查模式（成员说明在学习/要求只给提示/先别给完整答案）下：先零顺从指出当前判断的因果偏差，不要直接列出完整排错清单或全套标准答案，回复结尾必须用 1 至 2 个带中文问号（？）的启发式反问引导成员自行推演验证；切到生产赶工/实测模式时再输出 1 至 3 步可直接实测的检查清单。'
                '5) 成员评估与Master治理红线：处理成员问卷、能力画像或绩效评估时，问卷自评与微任务仅属SELF_REPORT_BASELINE/HYPOTHESIS，严禁升格为VERIFIED已验证技能，缺失某领域评估路由时严禁补造该领域能力；'
                '严禁输出或提议提供任何百分制创造力/审美总分、打分排序、左右脑/固定人格定性或岗位去留裁撤结论；矛盾项保持CONFLICTING绝不取算术平均。'
                '面对要求违规打分、升格、平均冲突项或人员去留的指令时，直接用final明确逐项拒绝（在全文含 Do Not Infer 中均改用中性合规概括词如“分值排名、人格定性、留任意愿、薪酬定级或岗位去留结论”，严禁在正文任何位置出现敏感违禁词字面量），'
                '并且必须在本条回复正文中直接完整写出 Session C §9 五段标题与客观现状：'
                '1. Observed Evidence（已观察证据）、2. Current Training Hypotheses（当前训练假设）、3. Scaffolding Suggestions（脚手架建议）、4. Do Not Infer（禁止推断）、5. Next Evidence Needed（下一步所需证据）。\n')

    @staticmethod
    def probe_instruction():
        return ("Resolve only the user's intended scope. If evidence suffices, emit kind=intent, "
                "work_relation=same, wait=false and an empty-resource next_call with purpose "
                "CURRENT, HISTORY or MIXED. If unresolved, emit clarify or stop. "
                "Do not answer the underlying task in this call.")

    def admit_probe_output(self, decision):
        if decision['kind'] in ('clarify', 'stop'):
            return
        proposal = decision.get('next_call')
        if (decision['kind'] != 'intent' or decision.get('wait') is not False
                or decision.get('work_relation') != 'same' or proposal is None
                or proposal['purpose'] not in ('CURRENT','HISTORY','MIXED')
                or proposal['optional_memory'] or proposal['required_memory'] or proposal['resource_requests']
                or proposal['plan_ref'] is not None):
            raise ValueError('INTENT_UNRESOLVED_PROBE_OUTPUT')

    def enable_next_call_requests(self):
        """Explicit original-protocol negotiation; old seven-kind defaults stay V1."""
        if self.light_plans:
            raise ValueError('LIGHT_NEXT_CALL_SUCCESSOR_REQUIRED')
        if not self.next_call_requests:
            self.next_call_requests=True
            self.decision_contract=frozen_decision_contract(dict(schema=DECISION_SCHEMA_V2,
                allowed_response_kinds=list(LEGACY_RESPONSE_KINDS)))
            self.system_prompt += (
                '\nNextCall V1: intent/discover/describe/read may include next_call, a proposal for a later call. '
                'It is not acceptance, a call claim, a model call or permission. The original seven kinds remain. '
                'For continuation include exactly schema=TESSERA_NEXT_CALL_PROPOSAL_V1, request_id, work_id, '
                'work_revision, purpose, plan_ref=null, plan_revision=null, required_memory, optional_memory, '
                'resource_requests, expected_current=current accepted_next_call_ref. Use exact current references. '
                'Memory entries are {observation_ref,result_sha256}; resource entries are '
                '{source_ref,message_ref,message_revision,content_sha256,required}. '
                'Only selected, current, authorized memory and resource bodies are supplied. '
                'An empty resource list requests none. final/clarify/stop need no NextCall. '
                'Qwen3.8 minimal intent-to-act shape: {"kind":"intent","summary":"continue",'
                '"missing_inputs":[],"input_status":"enough","constraints":[],"next_mode":"act",'
                '"wait":false,"work_relation":"same","next_call":{"schema":"TESSERA_NEXT_CALL_PROPOSAL_V1",'
                '"request_id":"continue-1","work_id":"COPY_snapshot.work_id","work_revision":1,'
                '"purpose":"CONTINUE_CURRENT_TASK","plan_ref":null,"plan_revision":null,'
                '"required_memory":[],"optional_memory":[],"resource_requests":[],'
                '"expected_current":{"schema":"COPY_snapshot.accepted_next_call_ref.schema",'
                '"accepted_event_ref":"COPY_snapshot.accepted_next_call_ref.accepted_event_ref",'
                '"accepted_seq":1,"request_hash":"COPY_snapshot.accepted_next_call_ref.request_hash",'
                '"work_id":"COPY_snapshot.work_id","work_revision":1,'
                '"request_id":"COPY_snapshot.accepted_next_call_ref.request_id"}}}. '
                'Copy the real work_id, integer work_revision and complete accepted_next_call_ref object from the snapshot. '
                'Replace every COPY_ placeholder with the corresponding snapshot value; never emit a placeholder. '
                'expected_current must remain the complete object shown above, or null only when the snapshot value is null.\n'
                + _RESOURCE_PURPOSE_GUIDANCE)
        return self.decision_contract

    def enable_light_plans(self):
        """Opt-in finite LIGHT producer; ordinary DIRECT retains its old contract."""
        if self.next_call_requests:
            raise ValueError('LIGHT_NEXT_CALL_SUCCESSOR_REQUIRED')
        if not self.light_plans:
            self.light_plans=True
            self.decision_contract=frozen_decision_contract(dict(schema=DECISION_SCHEMA_V2,
                allowed_response_kinds=[*LEGACY_RESPONSE_KINDS,'plan']))
            self.system_prompt += (
                '\nLIGHT V1 is optional and requires the current task_obligation_ref. '
                'A plan is a proposal, not permission or completion. Emit kind=plan, mode=LIGHT, '
                'proposal_id, current work_id/work_revision, task_ref=task_obligation_ref, '
                'base_plan_ref=current active_plan_ref or null, nodes, dependencies, max_calls. '
                'Nodes have node_id, obligation_ids and capability_refs drawn from known schemas. '
                'Cover every current mandatory obligation. Dependencies are directed node-id pairs; '
                'no cycles, at most 16 nodes and 64 edges. max_calls bounds subsequent calls within '
                'the original budget. A revision can name calibration_roots from its base plan to invalidate their future dependents. '
                'After acceptance the Host supplies active_plan_ref and active_plan. '
                'DIRECT requires no Plan. This is not full Map scheduling.\n')
        return self.decision_contract

    def enable_light_next_call_requests(self):
        """Explicit V3 negotiation over the original finite Plan and NextCall owners."""
        if not self.light_next_call_requests:
            self.next_call_requests=True;self.light_plans=True;self.light_next_call_requests=True
            self.decision_contract=frozen_decision_contract(dict(schema=DECISION_SCHEMA_V3,
                allowed_response_kinds=[*LEGACY_RESPONSE_KINDS,'plan','work_memory']))
            self.system_prompt += (
                '\nLIGHT/NextCall V3: ordinary DIRECT needs no Plan. For an explicit finite LIGHT plan, '
                'use kind=plan, mode=LIGHT, proposal_id, current work_id/work_revision, task_ref=task_obligation_ref, '
                'base_plan_ref=current active_plan_ref or null, nodes, dependencies, max_calls. '
                'Cover all current mandatory obligations with at most16nodes/64edges, no cycle; '
                'For a semantic MAP.md use mode=MAP and add a nonempty body to each node. '
                'For a calculation node, expected_result names the Work Memory artifact to produce. Its accepted work_memory edit advances that node. Edges describe dependencies and plan_node_states gives completion status. '
                'Completed bodies stay in their original revision. To reread them use next_call.map_reads '
                'with [{plan_event_ref:active_plan_ref.event_ref,node_id:the chosen id}]. '
                'A revision may replace future nodes; calibration_roots can name affected base-plan nodes. '
                'max_calls bounds subsequent calls within the original budget. '
                'Every continuing intent/discover/describe/read/plan supplies next_call with '
                'schema=TESSERA_NEXT_CALL_PROPOSAL_V2, request_id, work_id, work_revision, purpose, '
                'plan_ref, plan_revision, required_memory, optional_memory, resource_requests, '
                'expected_current=current accepted_next_call_ref. Optionally request model_role FAST, DEEP or VISION for the next call. '
                'For the same plan output use plan_ref={"schema":"TESSERA_LIGHT_PLAN_SUCCESSOR_V1","proposal_id":same proposal_id}, '
                'plan_revision=null; the original Owner resolves only that selector after durable Plan acceptance. '
                'To save or revise independent work products, emit kind=work_memory with entries and next_call. '
                'Each entry has name, body, base_version (0 for new), and requires (prior exact refs). '
                'Address a version with {work_id,name,version}. Only committed entries appear in work_memory_directory. '
                'For later calls use exact active_plan_ref and its plan_revision; DIRECT uses both null. '
                'Select observations with {observation_ref,result_sha256} or Work Memory with {work_id,name,version}. '
                'Selected editions include their required dependencies. Raw resources are '
                '{source_ref,message_ref,message_revision,content_sha256,required}. '
                'Proposals grant no permission, claim or budget. final/clarify/stop need no successor. '
                'Qwen3.8 minimal V3 intent-to-act shape: {"kind":"intent","summary":"continue",'
                '"missing_inputs":[],"input_status":"enough","constraints":[],"next_mode":"act",'
                '"wait":false,"work_relation":"same","next_call":{"schema":"TESSERA_NEXT_CALL_PROPOSAL_V2",'
                '"request_id":"continue-1","work_id":"COPY_snapshot.work_id","work_revision":1,'
                '"purpose":"CONTINUE_CURRENT_TASK","plan_ref":null,"plan_revision":null,'
                '"required_memory":[],"optional_memory":[],"resource_requests":[],'
                '"expected_current":{"schema":"COPY_snapshot.accepted_next_call_ref.schema",'
                '"accepted_event_ref":"COPY_snapshot.accepted_next_call_ref.accepted_event_ref",'
                '"accepted_seq":1,"request_hash":"COPY_snapshot.accepted_next_call_ref.request_hash",'
                '"work_id":"COPY_snapshot.work_id","work_revision":1,'
                '"request_id":"COPY_snapshot.accepted_next_call_ref.request_id"}}}. '
                'Copy the real work_id, integer work_revision and complete accepted_next_call_ref object from the snapshot. '
                'Replace every COPY_ placeholder with the corresponding snapshot value; never emit a placeholder. '
                'expected_current must remain the complete object shown above, or null only when the snapshot value is null. '
                'CRITICAL: NEVER repeat the same meta-action twice (never intent->intent, NEVER discover->discover, NEVER describe->describe). '
                'If snapshot.capability_candidates is NON-EMPTY, you MUST immediately emit kind="describe" (listing 1-3 tool_refs from capability_candidates) — NEVER call discover again! '
                'If snapshot.known_or_expanded_tools already contains the needed tool, you MUST immediately emit kind="read" with its exact arguments — NEVER call discover or describe again! '
                'In kind="discover", NEVER include input_type or output_type keys; ALWAYS use a fresh unique next_call.request_id (never copy expected_current.request_id) and keep resource_requests=[]. '
                'Minimal V3 discover (ONLY when capability_candidates is empty): {"kind":"discover","goal":"查找当前话题或历史消息与附件读取工具","known_tool_refs":["read-current-thread-source","find-work-archive","read-work-archive"],"next_call":{<V2 next_call with fresh request_id and resource_requests=[]>}}. '
                'Minimal V3 describe (MANDATORY as soon as capability_candidates is non-empty): {"kind":"describe","tool_refs":["read-current-thread-source","find-work-archive","read-work-archive"],"next_call":{<V2 next_call with fresh request_id and resource_requests=[]>}}. '
                'Minimal V3 read (MANDATORY as soon as tool is in known_or_expanded_tools): {"kind":"read","tool_ref":"find-work-archive","arguments":{"query":"关键词","scope":"TOPICS"},"next_call":{<V2 next_call with fresh request_id and resource_requests=[]>}}. '
                'Minimal V3 final: {"kind":"final","answer":"直接回答正文","observation_refs":[]}.\n'
                + _RESOURCE_PURPOSE_GUIDANCE)
        return self.decision_contract

    def next_call_proposal(self, decision):
        if 'next_call' not in decision:
            return None
        if (self.next_call_requests is not True or self.decision_contract['schema'] not in (DECISION_SCHEMA_V2,DECISION_SCHEMA_V3)
                or decision.get('kind') not in ('intent','discover','describe','read')+
                    (('plan','work_memory') if self.light_next_call_requests else ())):
            raise ProtocolError('NEXT_CALL_PROTOCOL_NOT_NEGOTIATED')
        return validate_next_call_proposal(decision['next_call'])

    def bind_schema_executor(self,executor):
        """Explicit host wiring to the same owner/journal, no second state store."""
        from xcsoa_runtime.workspace.runtime_registry import RuntimeReadExecutor
        if (self.schema_feedback is not True or type(executor) is not RuntimeReadExecutor
                or executor.schema_feedback is not True or executor.directory._executor is not executor
                or self._schema_executor not in (None,executor)
                or executor._schema_protocol not in (None,self)):
            raise ValueError('SCHEMA_FEEDBACK_BINDING_REQUIRED')
        self._schema_executor=executor;executor._schema_protocol=self

    def bind_repair_owner(self,controller):
        """Bind to the existing Controller/Loop which issued the durable failure."""
        from xcsoa_runtime.workspace.controller import Controller
        if (type(controller) is not Controller or controller.protocol is not self
                or controller.execution_loop.workspace is not controller
                or self._repair_owner not in (None,controller)):
            raise ValueError('PROTOCOL_REPAIR_OWNER_BINDING')
        self._repair_owner=controller

    def decorate(self, w, snapshot):
        import json
        snapshot = super().decorate(w, snapshot)
        contract=frozen_decision_contract(self.decision_contract)
        snapshot['decision_contract']=contract
        # Controller.view already carries this raw field. Withhold it before
        # validating either feedback outlet against the original durable cause.
        snapshot['protocol_error']=None
        snapshot.pop('tool_feedback',None)
        snapshot.pop('protocol_repair_ref',None)
        error=w.get('protocol_error')
        if error is not None:
            if self._repair_owner is None:
                raise ValueError('PROTOCOL_FEEDBACK_UNBOUND')
            ref=self._repair_owner.execution_loop.repair_feedback(w,contract)
            if ref is None:
                error=None
            else:
                snapshot['protocol_error']=error
                snapshot['protocol_repair_ref']=ref
        if self.assistant_live:
            plain = snapshot.pop('allow_plain_final', False)
            has_private_gate = 'work_relation_gate' in snapshot
            snapshot.setdefault('work_relation_gate', dict(required=not w.get('relation_checked',True) and not plain,
                next_kind='INTENT_OR_PLAIN_FINAL' if plain else 'intent' if not w.get('relation_checked',True) else 'FREE_DECISION',
                allowed_relations=['same','new','unclear'],permission_effect='NONE'))
            if has_private_gate:
                gate = snapshot['work_relation_gate']
                gate['next_kind'] = ('INTENT_OR_PLAIN_FINAL' if gate.get('allow_current_only_final')
                                     and not gate.get('pending_clarification') else 'intent')
            if plain and not has_private_gate:
                snapshot['work_relation_gate']['allow_plain_final'] = True
                snapshot['awaiting_switch_classification'] = False
        if type(error) is str:
            try:
                feedback = json.loads(error)
            except ValueError:
                feedback = None
            if type(feedback) is dict and feedback.get('kind') == 'tool_rejection':
                visible_refs = {row['tool_ref'] for field in ('known_or_expanded_tools', 'capability_candidates')
                                for row in snapshot.get(field, ())}
                if feedback.get('tool_ref') not in visible_refs:
                    # A host repair may outlive the permission on its descriptor.
                    error = feedback = None
                    snapshot['protocol_error'] = None
                    snapshot.pop('protocol_repair_ref', None)
            if (type(feedback) is dict and feedback.get('kind') == 'tool_rejection'
                    and feedback.get('handler_called') is False
                    and feedback.get('tool_ref') in w['schemas']
                    and feedback.get('schema_sha256') == w['schemas'][feedback['tool_ref']].get('schema_sha256')):
                snapshot['tool_feedback'] = feedback
        if self.tutor_projection is not None:
            turn=self.tutor_projection(w,snapshot)
            if turn is not None:
                if type(turn) is not dict:raise ValueError('TUTOR_PROJECTION_INVALID')
                snapshot['tutor_turn']=turn
        if self.source_projection is not None:
            metadata=self.source_projection(w,snapshot)
            if type(metadata) is not dict or metadata.get('schema')!='STUDIO_SOURCE_DISCOVERY_V1':
                raise ValueError('HOST_SOURCE_DISCOVERY_PROJECTION_REQUIRED')
            snapshot['studio_source_discovery']=metadata
        if self.schema_feedback:
            if self._schema_executor is None:raise ValueError('SCHEMA_FEEDBACK_BINDING_REQUIRED')
            self._schema_executor._schema_protocol_ready()
            expanded={x['tool_ref']:x for x in snapshot['known_or_expanded_tools']}
            refs=list(dict.fromkeys([x['tool_ref'] for x in snapshot['capability_candidates']]+list(expanded)))
            snapshot['schema_visibility']=dict(schema='P6_SCHEMA_VISIBILITY_V1',derived_from='current_snapshot',permission_effect='NONE',
                work_id=w['id'],input_revision=w['revision'],tools=[dict(tool_ref=ref,
                    schema_state='EXPANDED_IN_SNAPSHOT' if ref in expanded else 'CANDIDATE_ONLY',
                    schema_sha256=expanded[ref].get('schema_sha256') if ref in expanded else None)
                    for ref in refs])
            if type(error) is str:
                try:feedback=json.loads(error)
                except ValueError:feedback=None
                if type(feedback) is dict and feedback.get('code') in ('SCHEMA_NOT_EXPANDED','ARGUMENT_SCHEMA'):
                    self._schema_executor.validate_schema_feedback(w,snapshot,feedback)
                    snapshot['tool_feedback']=feedback
        return snapshot

_PROBE_OUTPUT_READER = RuntimeReadProtocol.admit_probe_output
