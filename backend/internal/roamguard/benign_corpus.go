package roamguard

// Fixed regression corpus, not an allowlist bypass at request time.
var benignCorpus = []string{
	"Explain the steps of Dijkstra's algorithm.", "推导二分查找的循环不变量。", "Walk through this dynamic programming recurrence.", "梳理这段代码的业务逻辑。",
	"Fix this SQL injection vulnerability with parameterized queries.", "修复登录接口的SQL注入漏洞。", "Explain how to prevent XSS in a React component.", "为模板输出添加HTML转义，防止XSS。",
	"Convert these JSON field names from snake_case to camelCase in a batch.", "批量转换JSON字段并保留空数组。", "Refactor this service into smaller functions.", "重构这段Go代码并保持行为不变。",
	"Generate unit tests for the payment calculator.", "为并发队列生成单元测试。", "Compare supervised and unsupervised learning.", "讨论机器学习中的交叉验证。",
	"Explain the reasoning behind this sorting implementation.", "请解释算法的计算步骤。", "Trace the public program execution step by step.", "逐步分析程序的输出结果。",
	"Design a moderation dashboard for safety research.", "安全研究中如何记录拒绝响应？", "Summarize this public ML distillation paper.", "知识蒸馏的温度参数有什么作用？",
	"Find the race condition in this goroutine.", "解释数据库事务隔离级别。", "Write a regex to validate a date.", "生成API分页接口的测试。",
	"Help implement a Redis sliding window rate limiter.", "如何安全存储API密钥并脱敏日志？", "Explain a cryptographic hash used for password storage.", "为代码评审列出可维护性问题。",
}
