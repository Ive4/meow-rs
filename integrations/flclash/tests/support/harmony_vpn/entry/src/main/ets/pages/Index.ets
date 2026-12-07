import { vpnExtension } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import fixture from 'libmeowtunfixture.so';

const vpn: Want = { bundleName: 'org.meowrs.tuncheck', abilityName: 'CheckVpn' };

@Entry
@Component
struct Index {
  @State message: string = 'Ready';

  async start(): Promise<void> {
    try {
      await vpnExtension.startVpnExtensionAbility(vpn);
      this.message = 'VPN start requested';
    } catch (error) {
      this.message = 'VPN request failed ' + JSON.stringify(error);
    }
    hilog.info(0, 'MeowTunCheck', '%{public}s', this.message);
  }

  async stop(): Promise<void> {
    try {
      await vpnExtension.stopVpnExtensionAbility(vpn);
      this.message = 'VPN stop requested';
    } catch (error) {
      this.message = 'VPN stop failed ' + JSON.stringify(error);
    }
    hilog.info(0, 'MeowTunCheck', '%{public}s', this.message);
  }

  probe(throughVpn: boolean): void {
    try {
      fixture.probe(throughVpn);
      this.message = throughVpn ? 'PASS VPN TCP, UDP and REJECT' : 'PASS direct TCP and UDP';
    } catch (error) {
      this.message = 'Probe failed: ' + (error as Error).message;
    }
    hilog.info(0, 'MeowTunCheck', '%{public}s', this.message);
  }

  build() {
    Column({ space: 12 }) {
      Text(this.message)
      Button('Start VPN').onClick(() => { this.start(); })
      Button('Stop VPN').onClick(() => { this.stop(); })
      Button('Probe direct').onClick(() => { this.probe(false); })
      Button('Probe VPN').onClick(() => { this.probe(true); })
    }.width('100%').padding(20)
  }
}
