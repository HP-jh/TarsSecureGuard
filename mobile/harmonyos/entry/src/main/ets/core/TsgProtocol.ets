export class GatewayConfig {
  baseUrl: string = '';
  token: string = '';
  name: string = '鸿蒙设备节点';
  skills: string[] = ['harmony.echo'];
  intervalSec: number = 15;
}

export interface TaskSummary {
  id: string;
  skill: string;
  from: string;
  to: string;
  status: string;
  intent: string;
  payload: string;
}

export interface HeartbeatResult {
  ok: boolean;
  client: string;
  serverTime?: number;
  pending?: number;
  running?: number;
}

export interface InboxResult {
  ok: boolean;
  agent: string;
  tasks: TaskSummary[];
}

export interface ClaimResult {
  ok: boolean;
  task?: TaskSummary;
}

export interface ResultAck {
  ok: boolean;
}

export interface AgentRunResult {
  runtime: string;
  status: string;
  output: string;
  error: string;
}

export interface BeaconCard {
  nodeId?: string;
  agentId?: string;
  endpoint?: string;
  level?: string;
}

export interface DiscoveryPacket {
  magic?: string;
  card?: BeaconCard;
}

export interface BeaconInfo {
  nodeId: string;
  agentId: string;
  endpoint: string;
  level: string;
  address: string;
}

export class RuntimeState {
  connected: boolean = false;
  running: boolean = false;
  status: string = '未配置网关';
  agent: string = '';
  pending: number = 0;
  lastHeartbeatMs: number = 0;
  tasks: TaskSummary[] = [];
  logs: string[] = [];
}

export class TsgHttpError extends Error {
  code: number;

  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

export class TokenMask {
  static mask(token: string): string {
    if (token.length <= 8) {
      return '••••';
    }
    return token.substring(0, 6) + '…' + token.substring(token.length - 4);
  }
}

export class Skills {
  static readonly ALL: string[] = ['harmony.echo', 'harmony.bridge'];

  static executable(skill: string, enabled: string[]): boolean {
    if (!skill || !skill.startsWith('harmony.')) {
      return false;
    }
    return enabled.includes(skill) && Skills.ALL.includes(skill);
  }
}

function isPrivateIPv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) {
    return false;
  }
  const nums: number[] = [];
  for (let i = 0; i < parts.length; i++) {
    if (parts[i].length === 0 || parts[i].length > 3) {
      return false;
    }
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255 || String(n) !== parts[i]) {
      return false;
    }
    nums.push(n);
  }
  if (nums[0] === 127 || nums[0] === 10) {
    return true;
  }
  if (nums[0] === 192 && nums[1] === 168) {
    return true;
  }
  if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) {
    return true;
  }
  if (nums[0] === 169 && nums[1] === 254) {
    return true;
  }
  return false;
}

export class GatewayUrl {
  static isLocalOrPrivate(host: string): boolean {
    const h = host.toLowerCase();
    if (h === 'localhost' || h === '::1' || h.endsWith('.local') || h.endsWith('.lan')) {
      return true;
    }
    if (h.startsWith('fe80') || h.startsWith('fc') || h.startsWith('fd')) {
      return true;
    }
    return isPrivateIPv4(h);
  }

  static normalize(raw: string): string {
    let s = raw.trim();
    if (s.length === 0) {
      throw new Error('网关地址不能为空');
    }
    let scheme = '';
    if (s.startsWith('http://')) {
      scheme = 'http';
      s = s.substring(7);
    } else if (s.startsWith('https://')) {
      scheme = 'https';
      s = s.substring(8);
    } else {
      throw new Error('仅支持 http:// 或 https:// 地址');
    }
    if (s.includes('@')) {
      throw new Error('地址不能包含用户名或密码');
    }
    if (s.includes('?') || s.includes('#')) {
      throw new Error('地址不能带查询参数或锚点');
    }
    while (s.endsWith('/')) {
      s = s.substring(0, s.length - 1);
    }
    if (s.length === 0) {
      throw new Error('缺少主机名');
    }
    if (s.includes('/')) {
      throw new Error('不支持子路径，请填 scheme://host:port');
    }
    let host = s;
    let port = '';
    let ipv6 = false;
    if (s.startsWith('[')) {
      const end = s.indexOf(']');
      if (end < 0) {
        throw new Error('IPv6 地址缺少右括号');
      }
      host = s.substring(1, end);
      ipv6 = true;
      const rest = s.substring(end + 1);
      if (rest.startsWith(':')) {
        port = rest.substring(1);
      } else if (rest.length > 0) {
        throw new Error('IPv6 地址格式不合法');
      }
    } else {
      const idx = s.lastIndexOf(':');
      if (idx >= 0) {
        host = s.substring(0, idx);
        port = s.substring(idx + 1);
      }
    }
    if (host.length === 0 || host.includes(' ') || host.includes(':') || host.includes('/')) {
      throw new Error('主机名不合法（IPv6 请加方括号）');
    }
    if (port.length > 0) {
      const p = Number(port);
      if (!Number.isInteger(p) || p < 1 || p > 65535 || String(p) !== port) {
        throw new Error('端口号不合法');
      }
    }
    if (scheme === 'http' && !GatewayUrl.isLocalOrPrivate(host)) {
      throw new Error('明文 HTTP 仅允许本机或局域网地址；公网请用 HTTPS');
    }
    const hostOut = ipv6 ? '[' + host + ']' : host;
    return scheme + '://' + hostOut + (port.length > 0 ? ':' + port : '');
  }
}

export class ErrorText {
  static describe(e: Error): string {
    if (e instanceof TsgHttpError) {
      if (e.code === 401) {
        return '令牌无效或已吊销（401）：请在网关重新生成 tsgcol_ 客户端令牌';
      }
      if (e.code === 404) {
        return '网关未启用协作面或接口不存在（404）：请在网关开启协作面';
      }
      if (e.code === 0) {
        return '无法连接网关：' + e.message;
      }
      return '网关返回 HTTP ' + e.code + '：' + e.message;
    }
    return e.message ? e.message : '未知错误';
  }
}