import { http } from '@kit.NetworkKit';
import { AgentRunResult, ClaimResult, HeartbeatResult, InboxResult, ResultAck, TaskSummary, TsgHttpError } from './TsgProtocol';

interface ErrorBody {
  error?: string;
  message?: string;
}

interface HeartbeatBody {
  name: string;
  metadata: string;
  skills: string[];
}

interface ClaimBody {
  taskId: string;
}

interface ResultBody {
  taskId: string;
  status: string;
  result: string;
  error: string;
}

interface RawTask {
  id?: string;
  skill?: string;
  from?: string;
  to?: string;
  status?: string;
  intent?: string;
  payload?: Object;
}

interface RawInbox {
  ok?: boolean;
  agent?: string;
  tasks?: RawTask[];
}

interface RawClaim {
  ok?: boolean;
  task?: RawTask;
}

interface BridgeRunBody {
  runtime: string;
  prompt: string;
  timeoutSeconds: number;
}

interface RawBridgeResult {
  runtime?: string;
  status?: string;
  output?: string;
  error?: string;
}

interface RawBridgeResponse {
  ok?: boolean;
  result?: RawBridgeResult;
}

function payloadText(value: Object | undefined): string {
  if (value === undefined || value === null) {
    return '';
  }
  const encoded = JSON.stringify(value) ?? '';
  if (encoded.length >= 2 && encoded.startsWith('"') && encoded.endsWith('"')) {
    return encoded.substring(1, encoded.length - 1);
  }
  return encoded;
}

function normalizeTask(raw: RawTask): TaskSummary {
  return {
    id: raw.id ? raw.id : '',
    skill: raw.skill ? raw.skill : '',
    from: raw.from ? raw.from : '',
    to: raw.to ? raw.to : '',
    status: raw.status ? raw.status : '',
    intent: raw.intent ? raw.intent : '',
    payload: payloadText(raw.payload)
  };
}

async function requestText(method: http.RequestMethod, url: string, token: string, body: string,
  readTimeoutMs: number = 12000): Promise<string> {
  const request = http.createHttp();
  const headers: Record<string, string> = {
    'Accept': 'application/json',
    'User-Agent': 'TarsSecureGuard-Harmony/5.6.2'
  };
  if (token.length > 0) {
    headers['X-TSG-Collab-Token'] = token;
  }
  if (body.length > 0) {
    headers['Content-Type'] = 'application/json; charset=utf-8';
  }
  const options: http.HttpRequestOptions = {
    method: method,
    header: headers,
    connectTimeout: 5000,
    readTimeout: readTimeoutMs,
    expectDataType: http.HttpDataType.STRING
  };
  if (body.length > 0) {
    options.extraData = body;
  }
  try {
    const response = await request.request(url, options);
    const code = Number(response.responseCode);
    const text = typeof response.result === 'string' ? response.result : (JSON.stringify(response.result) ?? '');
    if (code >= 200 && code < 300) {
      return text;
    }
    let message = text.length > 0 ? text.substring(0, 160) : `HTTP ${code}`;
    try {
      const errBody = JSON.parse(text) as ErrorBody;
      if (errBody.error) {
        message = errBody.error;
      } else if (errBody.message) {
        message = errBody.message;
      }
    } catch (parseError) {
      // 响应不是 JSON 时保留截断后的文本
    }
    throw new TsgHttpError(code, message);
  } catch (e) {
    if (e instanceof TsgHttpError) {
      throw e;
    }
    const err = e as Error;
    throw new TsgHttpError(0, err.message ? err.message : '网络请求失败');
  } finally {
    request.destroy();
  }
}

export class TsgApi {
  private baseUrl: string;
  private token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl;
    this.token = token;
  }

  async heartbeat(name: string, skills: string[], metadata: string): Promise<HeartbeatResult> {
    const body: HeartbeatBody = { name: name, metadata: metadata, skills: skills };
    const text = await requestText(http.RequestMethod.POST, this.baseUrl + '/api/collab/client/heartbeat',
      this.token, JSON.stringify(body));
    const parsed = JSON.parse(text) as HeartbeatResult;
    if (parsed.ok !== true) {
      throw new TsgHttpError(0, '心跳响应缺少 ok=true');
    }
    return parsed;
  }

  async inbox(): Promise<TaskSummary[]> {
    const text = await requestText(http.RequestMethod.GET, this.baseUrl + '/api/collab/client/inbox',
      this.token, '');
    const parsed = JSON.parse(text) as RawInbox;
    if (parsed.ok === false) {
      throw new TsgHttpError(0, '收件箱返回 ok=false');
    }
    const out: TaskSummary[] = [];
    if (parsed.tasks) {
      for (let i = 0; i < parsed.tasks.length; i++) {
        out.push(normalizeTask(parsed.tasks[i]));
      }
    }
    return out;
  }

  async claim(taskId: string): Promise<TaskSummary | null> {
    const body: ClaimBody = { taskId: taskId };
    const text = await requestText(http.RequestMethod.POST, this.baseUrl + '/api/collab/client/claim',
      this.token, JSON.stringify(body));
    const parsed = JSON.parse(text) as RawClaim;
    if (parsed.ok === false) {
      return null;
    }
    if (!parsed.task) {
      return null;
    }
    return normalizeTask(parsed.task);
  }

  async agentRun(runtime: string, prompt: string, timeoutSeconds: number): Promise<AgentRunResult> {
    const body: BridgeRunBody = { runtime: runtime, prompt: prompt, timeoutSeconds: timeoutSeconds };
    const text = await requestText(http.RequestMethod.POST, this.baseUrl + '/api/collab/client/agent/run',
      this.token, JSON.stringify(body), 200000);
    const parsed = JSON.parse(text) as RawBridgeResponse;
    if (!parsed.result) {
      throw new TsgHttpError(0, '网关未返回智能体执行结果');
    }
    return {
      runtime: parsed.result.runtime ? parsed.result.runtime : runtime,
      status: parsed.result.status ? parsed.result.status : '',
      output: parsed.result.output ? parsed.result.output : '',
      error: parsed.result.error ? parsed.result.error : ''
    };
  }

  async result(taskId: string, status: string, resultText: string, errorText: string): Promise<void> {
    const body: ResultBody = { taskId: taskId, status: status, result: resultText, error: errorText };
    const text = await requestText(http.RequestMethod.POST, this.baseUrl + '/api/collab/client/result',
      this.token, JSON.stringify(body));
    let ack: ResultAck = { ok: true };
    try {
      ack = JSON.parse(text) as ResultAck;
    } catch (parseError) {
      ack = { ok: true };
    }
    if (ack.ok === false) {
      throw new TsgHttpError(0, '回执上报被网关拒绝');
    }
  }
}