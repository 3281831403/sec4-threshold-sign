同一份份额被提交两次，门限计数就被凑够了，一个参与者单独签出了本该三人同意的结果：每份份额必须来自不同参与者；份额必须校验有效性；门限必须来自策略而不是请求；重复份额不得计数；份额必须绑定待签内容；批量处理各请求独立。不变量是：少于门限的份额永远无法产出签名；同一参与者无法贡献两份。本仓库提供一个门限签名审批流的最小实现和五条公开测试，用来检验这些约束是否真正落到代码路径上。

数据约定

份额是包含 participant、value、commitment 和 message 的映射，commitment 是对参与者和份额值的公开承诺。

策略包含 threshold、require_validity 和 allow_duplicates 三个字段。

签名请求包含 message、shares 和 threshold 三个字段。

组合结果在成功时包含 ok、signature、threshold 和 participants，失败时包含 ok、error，必要时附带 count 与 participants。

运行

从仓库根目录执行 python -m pytest tests -q。

本仓库只用于教学与测试，不实现真实密码学签名，不应被用于生产环境。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

