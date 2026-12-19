package agentbridge

// scripts.go —— 内嵌的多智能体协作脚本（不 vendor 上游代码，只调用本机已安装的可选包）。
//
// crewai_runner.py 通过 sys.argv[1] 读取任务文件，不把用户输入拼进 Python 源码，
// 避免引号/换行注入；两角色顺序协作，不注册工具、不写文件。

const crewAIRunnerScript = `# TSG embedded CrewAI adapter (v5.6.2)
# 仅做纯文本推理协作，不启用外部工具与文件写入。
import sys

def main():
    if len(sys.argv) < 2:
        print("缺少任务文件参数", file=sys.stderr)
        return 2
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        idea = fh.read().strip()
    if not idea:
        print("任务为空", file=sys.stderr)
        return 2
    try:
        from crewai import Agent, Task, Crew, Process
    except Exception as exc:
        print("未安装 crewai 或导入失败: " + str(exc), file=sys.stderr)
        return 3
    researcher = Agent(
        role="调研员",
        goal="拆解任务事实、约束与风险，给出可验证的依据",
        backstory="你擅长把复杂问题拆成结构化事实，并明确标注假设与未知项。",
        allow_delegation=False,
        verbose=False,
    )
    editor = Agent(
        role="整合编辑",
        goal="综合调研结论，给出简洁、可执行的最终答复",
        backstory="你负责把分析整理成结论先行、步骤清楚的交付文本。",
        allow_delegation=False,
        verbose=False,
    )
    research_task = Task(
        description="请分析以下任务并列出要点、依据、风险：\n" + idea,
        expected_output="结构化的调研要点清单（中文，简洁）",
        agent=researcher,
    )
    final_task = Task(
        description="基于调研结果输出最终答复，保留关键依据与下一步建议。\n原始任务：\n" + idea,
        expected_output="结论先行、分点清晰的最终答复（中文）",
        agent=editor,
        context=[research_task],
    )
    crew = Crew(
        agents=[researcher, editor],
        tasks=[research_task, final_task],
        process=Process.sequential,
        verbose=False,
    )
    result = crew.kickoff()
    raw = getattr(result, "raw", None)
    text = raw if isinstance(raw, str) and raw.strip() else str(result)
    print(text)
    return 0

if __name__ == "__main__":
    sys.exit(main())
`
