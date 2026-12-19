import { socket } from '@kit.NetworkKit';
import { buffer } from '@kit.ArkTS';
import { BeaconInfo, DiscoveryPacket } from './TsgProtocol';

export class UdpBeacon {
  static readonly DISCOVERY_PORT: number = 18891;
  static readonly DISCOVERY_MAGIC: string = 'TSG-DISCOVER/1';

  static parsePacket(text: string, senderHost: string): BeaconInfo | null {
    let packet: DiscoveryPacket;
    try {
      packet = JSON.parse(text) as DiscoveryPacket;
    } catch (e) {
      return null;
    }
    if (packet.magic !== UdpBeacon.DISCOVERY_MAGIC || !packet.card) {
      return null;
    }
    const card = packet.card;
    let endpoint = card.endpoint ? card.endpoint : '';
    if (endpoint.length === 0) {
      endpoint = 'http://' + senderHost + ':18889';
    }
    while (endpoint.endsWith('/')) {
      endpoint = endpoint.substring(0, endpoint.length - 1);
    }
    return {
      nodeId: card.nodeId ? card.nodeId : 'unknown',
      agentId: card.agentId ? card.agentId : '-',
      endpoint: endpoint,
      level: card.level ? card.level : '-',
      address: senderHost
    };
  }

  /** 只监听 UDP 18891 的 TSG-DISCOVER/1 信标，不主动发包含签名能力的广播。 */
  static scan(durationMs: number): Promise<BeaconInfo[]> {
    return new Promise<BeaconInfo[]>((resolve, reject) => {
      const udp = socket.constructUDPSocketInstance();
      const found: BeaconInfo[] = [];
      let finished = false;
      let timer = -1;

      const onMessage = (info: socket.SocketMessageInfo): void => {
        if (finished) {
          return;
        }
        try {
          const text = buffer.from(info.message).toString('utf-8');
          const host = info.remoteInfo && info.remoteInfo.address ? info.remoteInfo.address : '';
          const bean = UdpBeacon.parsePacket(text, host);
          if (bean !== null) {
            let exists = false;
            for (let i = 0; i < found.length; i++) {
              if (found[i].nodeId === bean.nodeId && found[i].endpoint === bean.endpoint) {
                exists = true;
                break;
              }
            }
            if (!exists) {
              found.push(bean);
            }
          }
        } catch (e) {
          // 忽略非文本或畸形 UDP 包
        }
      };

      const finish = (err: Error | null): void => {
        if (finished) {
          return;
        }
        finished = true;
        if (timer >= 0) {
          clearTimeout(timer);
        }
        try {
          udp.off('message', onMessage);
        } catch (e) {
          // ignore
        }
        udp.close().then(() => {
          if (err !== null) {
            reject(err);
          } else {
            resolve(found);
          }
        }).catch(() => {
          if (err !== null) {
            reject(err);
          } else {
            resolve(found);
          }
        });
      };

      udp.on('message', onMessage);
      const bindOptions: socket.UDPExtraOptions = {
        address: '0.0.0.0',
        port: UdpBeacon.DISCOVERY_PORT,
        family: 1
      };
      udp.bind(bindOptions).then(() => {
        return udp.startReceiving();
      }).then(() => {
        timer = setTimeout(() => {
          finish(null);
        }, durationMs);
      }).catch((e: Error) => {
        finish(e);
      });
    });
  }
}