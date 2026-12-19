import { GatewayConfig, RuntimeState, Skills, TaskSummary, TsgHttpError } from './TsgProtocol';
import { TsgApi } from './TsgHttp';
import { PendingResult, SecurePrefs } from './SecurePrefs';


interface BridgeTaskPayload {
  runtime?: string;
  prompt?: string;
  timeoutSeconds?: number;
}

export class CollabNode {
  static appendLog(prev: string[], line: string): string[] {
    const next: string[] = prev.slice();
    const stamp = new Date().toTimeString().substring(0, 8);
    next.unshift(stamp + ' ' + line);
    if (next.length > 24) {
      next.length = 24;
    }
    return next;
  }

  static failed(prev: RuntimeState, message: string): RuntimeState {
    const next = new RuntimeState();
    next.running = prev.running;
    next.connected = false;
    next.status = message;
    next.agent = prev.agent;
    next.pending = prev.pending;
    next.lastHeartbeatMs = prev.lastHeartbeatMs;
    next.tasks = prev.tasks;
    next.logs = CollabNode.appendLog(prev.logs, message);
    return next;
  }

  /** 一轮完整协作：心跳 → 补发离线回执 → 拉收件箱 → 领取本机技能任务 → 执行 → 回传。 */
  static async tick(config: GatewayConfig, prefs: SecurePrefs, prev: RuntimeState): Promise<RuntimeState> {
    const api = new TsgApi(config.baseUrl, config.token);
    const next = new RuntimeState();
    next.running = true;
    next.tasks = prev.tasks.slice();
    next.logs = prev.logs.slice();

    const hb = await api.heartbeat(config.name, config.skills, 'harmony-companion/5.7.0');
    next.connected = true;
    next.agent = hb.client ? hb.client : config.name;
    next.pending = hb.pending ? hb.pending : 0;
    next.lastHeartbeatMs = Date.now();
    next.status = '在线 · 待处理 ' + next.pending;
    next.logs = CollabNode.appendLog(next.logs, '心跳正常，客户端 ' + next.agent);

    const queued = prefs.loadPending();
    if (queued.length > 0) {
      const remain: PendingResult[] = [];
      let flushed = 0;
      for (let i = 0; i < queued.length; i++) {
        const item = queued[i];
        try {
          await api.result(item.taskId, item.status, item.result, item.error);
          flushed++;
        } catch (e) {
          if (e instanceof TsgHttpError && (e.code === 401 || e.code === 404)) {
            throw e;
          }
          remain.push(item);
        }
      }
      if (remain.length !== queued.length) {
        await prefs.savePending(remain);
      }
      if (flushed > 0) {
        next.logs = CollabNode.appendLog(next.logs, '补发离线回执 ' + flushed + ' 条');
      }
    }

    const tasks = await api.inbox();
    next.tasks = tasks;

    let executed = 0;
    for (let i = 0; i < tasks.length; i++) {
      const summary: TaskSummary = tasks[i];
      if (summary.status !== 'queued' || !Skills.executable(summary.skill, config.skills)) {
        continue;
      }
      const claimed = await api.claim(summary.id);
      if (claimed === null) {
        continue;
      }
      let status = 'completed';
      let resultText = '';
      let errorText = '';
      if (claimed.skill === 'harmony.echo') {
        const detailSource = claimed.payload.length > 0 ? claimed.payload : claimed.intent;
        const detail = detailSource.substring(0, 600);
        resultText = '鸿蒙伴随节点已执行 ' + claimed.id + '：' + detail;
      } else if (claimed.skill === 'harmony.bridge') {
        const raw = (claimed.payload.length > 0 ? claimed.payload : claimed.intent).trim();
        if (raw.length === 0) {
          status = 'failed';
          errorText = 'agent bridge 任务缺少 prompt';
        } else {
          let runtime = '';
          let prompt = raw;
          let timeoutSeconds = 60;
          try {
            if (raw.startsWith('{')) {
              const obj = JSON.parse(raw) as BridgeTaskPayload;
              runtime = obj.runtime ? obj.runtime.trim() : '';
              prompt = obj.prompt ? obj.prompt.trim() : '';
              timeoutSeconds = obj.timeoutSeconds ? obj.timeoutSeconds : 60;
              if (timeoutSeconds < 5) {
                timeoutSeconds = 5;
              }
              if (timeoutSeconds > 300) {
                timeoutSeconds = 300;
              }
            }
            if (prompt.length === 0) {
              status = 'failed';
              errorText = 'agent bridge 任务缺少 prompt';
            } else {
              const bridge = await api.agentRun(runtime, prompt, timeoutSeconds);
              if (bridge.status === 'completed') {
                resultText = bridge.output.length > 0 ? bridge.output.substring(0, 4000) : ('网关已执行 ' + bridge.runtime);
                status = 'completed';
              } else {
                status = 'failed';
                resultText = bridge.output.length > 0 ? bridge.output.substring(0, 1000) : '';
                errorText = bridge.error.length > 0 ? bridge.error : ('智能体运行状态：' + bridge.status);
              }
            }
          } catch (e) {
            status = 'failed';
            const err = e as Error;
            errorText = err.message ? err.message : '调用网关智能体桥接失败';
          }
        }
      } else {
        status = 'failed';
        errorText = '本机未实现技能 ' + claimed.skill;
      }
      try {
        await api.result(claimed.id, status, resultText, errorText);
        next.logs = CollabNode.appendLog(next.logs, '任务 ' + claimed.id + '（' + claimed.skill + '）→ ' + status);
      } catch (e) {
        const err = e as Error;
        const pending = prefs.loadPending();
        pending.push({ taskId: claimed.id, status: status, result: resultText, error: errorText });
        await prefs.savePending(pending);
        next.logs = CollabNode.appendLog(next.logs, '回执暂存发件箱：' + (err.message ? err.message : '网络错误'));
      }
      executed++;
    }

    if (executed > 0) {
      try {
        next.tasks = await api.inbox();
      } catch (e) {
        // 已执行的回执已上报，刷新列表失败不覆盖本轮结果
      }
      next.logs = CollabNode.appendLog(next.logs, '本轮执行 ' + executed + ' 个任务');
    }
    return next;
  }
}