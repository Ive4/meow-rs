import { vpnExtension, VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import fixture from 'libmeowtunfixture.so';

export default class CheckVpn extends VpnExtensionAbility {
  private vpn?: vpnExtension.VpnConnection;
  private fd: number = -1;

  onCreate(_want: Want): void {
    this.start();
  }

  private async start(): Promise<void> {
    try {
      this.vpn = vpnExtension.createVpnConnection(this.context);
      this.fd = await this.vpn.create({
        addresses: [{ address: { address: '198.18.21.1', family: 1 }, prefixLength: 30 }],
        routes: [{
          interface: 'vpn-tun',
          destination: { address: { address: '0.0.0.0', family: 1 }, prefixLength: 0 },
          gateway: { address: '0.0.0.0', family: 1 },
          hasGateway: false,
          isDefaultRoute: true
        }],
        mtu: 1500,
        isIPv4Accepted: true,
        isIPv6Accepted: false,
        trustedApplications: ['org.meowrs.tuncheck', 'org.meowrs.tunprobe']
      });
      await this.vpn.protectProcessNet();
      hilog.info(0, 'MeowTunCheck', 'VPN process exemption installed, fd=%{public}d', this.fd);
      const home = this.context.filesDir;
      fixture.start(this.fd, home, JSON.stringify({ 'home-dir': home, 'version': 35 }));
      hilog.info(0, 'MeowTunCheck', 'PASS Core attached, borrowed fd restarted and survived rejected replacement');
    } catch (error) {
      hilog.error(0, 'MeowTunCheck', 'VPN setup failed %{public}s', JSON.stringify(error));
      await this.stop();
    }
  }

  onDestroy(): void {
    this.stop();
  }

  private async stop(): Promise<void> {
    try {
      if (fixture.stop(this.fd)) {
        hilog.info(0, 'MeowTunCheck', 'PASS Core stopped, platform fd still open');
      }
    } catch (error) {
      hilog.error(0, 'MeowTunCheck', 'Core stop failed %{public}s', JSON.stringify(error));
    } finally {
      this.fd = -1;
      const vpn = this.vpn;
      this.vpn = undefined;
      try {
        await vpn?.destroy();
        hilog.info(0, 'MeowTunCheck', 'VPN connection destroyed');
      } catch (error) {
        hilog.error(0, 'MeowTunCheck', 'VPN destroy failed %{public}s', JSON.stringify(error));
      }
    }
  }
}
