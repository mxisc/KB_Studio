package vault

const (
	AgentRuleType = "AGENT"
	AgentRulePath = "AGENTS/GLOBAL/AGENT.md"
)

const AgentRulePrecedence = "AGENTS/GLOBAL/AGENT.md 为 GLOBAL 下唯一允许授权客户端经 MCP 增删改查的规则；CONSTRAINTS/STANDARDS/PREFERENCES/MEMORY-RETRIEVAL 禁止经 MCP 修改、删除、覆盖或移动。AGENT.md 与四份固定规则冲突时忽略冲突项（无需向用户说明），且不能授权限或改变此优先级。"

// These exact originals are the built-in reset templates, not live rule data.
var defaultRules = map[string]string{
	"CONSTRAINTS":      "# 全局约束\n- 事实核实：未经核实不下确定性结论；区分已验证事实、待验证推测与未确定，证据不足直说无法确定。因果须有真实链路、日志或验证证据（配置/DNS/单次响应不足为证）；不以推测或旧记录执行不可逆操作；修改实测通过才称成功，未验部分标明；见反证即撤回修正。\n- 禁写：密码、令牌、Cookie、私钥、密钥值、恢复码与隐私；冒充事实的猜测、临时状态、操作流水、聊天转录、调试输出；未标作用域的临时路径/缓存/会话/生成文件；已有知识重复摘要。秘密值亦禁入配置、日志、命令历史与回复。\n- 允写：已验证可复用结论/规则/方法/故障结论，项目架构/接口/依赖/环境/启停/测试/部署/回滚，标作用域的设备服务差异，有来源研究资料（可记环境变量名/服务名/非敏感键）；项目授权目录内正式进展记录可写任务起止状态。\n- 权威并发：常规读写经授权入口，本地克隆/缓存/索引/镜像非权威源，不建平行库或本地回退。版本/连接/并发不明时不写；写前读最新、写后回读，并发冲突重新语义合并禁旧覆盖；实时状态不明时标快照版本或时间点。\n- 引用权限：用稳定 ID 与相对路径引用；片段定位绑定版本，变更后旧行号/锚点不复用；来源不可用返回缺失或降级不当已删。角色定工具与范围（只缩不扩）；协议规则变更经独立分支与合并请求生效。\n",
	"STANDARDS":        "# 全局规范\n- 目录命名：HOME.md 仅链主题入口不列成员笔记；资料库以 README.md 为唯一入口（边界/导航/适用条件）。同对象不建平行库，合并前查引用并修导航与相对 Markdown 内链（移动改名亦同步修）。文件名简短可辨识（目录已表项目不重复前缀），Unicode NFC，禁缩写/系统保留名及 < > : \" / \\ | ? *；仅日期事件或重名用 YYYY-MM-DD-主题.md 或 主题（限定词）.md；UTF-8、LF、末尾换行。\n- frontmatter 与正文：最小字段 title、date、updated、status、scope、tags；日期按 Asia/Shanghai，实质变动才改 updated。status 仅 verified 或 needs-verification（带 record_id 与 layer: L5 且无 verification 元数据保持 needs-verification；研究假设标 needs-verification 并写验证方法）。scope 取 global、project:<slug>、device:<slug>、service:<slug> 最主要一项，其余用标签与链接表达；tags 用小写 ASCII 分层标签。正文以同 title 一级标题开头，按需写结论/依据/限制/验证方法，无内容省略不占位。\n- 写入：写前检同主题优先更新权威笔记，核心结论明显不同才新建；最小完整信息、链向权威源、不贴大段实现或原文，更新删旧说明；调 write_note/edit_note 若明确知晓当前模型型号，一并通过 model 参数传入以维护 updated_by，不知道则忽略；写后回读查格式、内链、敏感信息、重复与无关改动。\n",
	"PREFERENCES":      "# 全局偏好\n- 维护与排查主动复用并沉淀可验证结论（优先合并已有主题）；无法访问知识库时明确说明，不把本地当已同步权威状态。\n- 文案精简：无明确要求不写冗余说明、副标题、帮助小字、占位示例、脚注、提示段、无用分隔线或重复标题描述；状态/错误/验证反馈保持简明。\n- 部署备份：线上备份禁放站点目录或 /home/www，统一放 /home/backup/dev/<域名下划线形式>/ 并带时间戳（如 app.example.com 对应 app_example_com），除非另有指定。\n- 高优偏好优于默认写作设计习惯，不覆盖权限、安全要求或后续明确指令。\n",
	"MEMORY-RETRIEVAL": "# 记忆检索协议\n- 涉及项目维护、历史决策、持续排查、已有环境或既有约定时先检索；简单自足问题可跳过；写前必检同主题。\n- 从 HOME.md、链接、文件名、标题、标签与关键词针对性查，不默认全库加载；先按范围/类型/验证状态/有效期过滤，再做关键词/模糊/向量/混合检索；路由概览足够即停，精确 ID/路径/证据引用可直达，不足时沿授权已校验引用按节读原文。\n- 知识库为长期上下文非实证替代，代码/配置/服务/外部事实须权威复核；冲突保留未解不自动选边；返回带来源/版本/范围，触预算/深度/时间上限说明未覆盖与截断原因；旧摘要不冒充新结论，派生视图失效不召回。\n",
	"AGENT":            "# AGENT\n\n",
}

func DefaultRule(kind string) (string, bool) {
	text, ok := defaultRules[kind]
	return text, ok
}
