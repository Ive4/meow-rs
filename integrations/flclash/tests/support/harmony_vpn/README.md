# OpenHarmony VPN fixture

The test uses the release Rust Core C ABI in a real `VpnExtensionAbility`.
The probe runs under a separate application UID. The VPN captures both fixture
UIDs, and the extension awaits `protectProcessNet()` before starting the Core.

Use an isolated x86_64 guest with OpenHarmony API 26 and the standard VPN
authorization dialog. The fixture was exercised with an `EPYC-v5` CPU model
on Windows WHPX. [OpenHarmony QEMU v20261114 phone image](https://github.com/harmony-contrib/ohos-qemu/releases/tag/v20261114)

Provide an IPv4 echo peer that the guest can reach outside its on-link subnet.
OpenHarmony can route on-link addresses ahead of the VPN, including QEMU's
`10.0.2.2` host alias.

From the repository root, build the release library and the guest bridge.

```bash
export OHOS_NDK_HOME=/path/to/openharmony/native
export RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu
export FIXTURE_PEER=172.18.10.10
fixture=integrations/flclash/tests/support/harmony_vpn
bash integrations/flclash/build-mobile.sh x86_64-unknown-linux-ohos /tmp/meow-ohos-core
bash "$fixture/build-native.sh" "$OHOS_NDK_HOME" /tmp/meow-ohos-core "$FIXTURE_PEER"
python3 "$fixture/prepare-probe.py" "$fixture" /tmp/meow-ohos-probe
```

Run `python3 echo-peer.py 17720 <listen IPv4>` and `python3 echo-peer.py 17721
<listen IPv4>` on the peer. Both ports echo TCP and UDP. The Core profile
rejects the second port so the probe can detect direct traffic that bypasses
the tunnel.

Install `@ohos/hvigor` and `@ohos/hvigor-ohos-plugin` version 6.26.2 from the
[HarmonyOS npm registry](https://repo.harmonyos.com/npm/). Set
`OHOS_BASE_SDK_HOME` to the SDK directory whose `26.0.0` subdirectory holds
`ets`, `js`, `native`, `toolchains` and `previewer`.

Use Hvigor in both app directories to run `assembleHap --mode module
-p product=default -p module=entry@default --no-daemon`.
Sign development HAPs for `org.meowrs.tuncheck` and
`org.meowrs.tunprobe`, then install them with HDC. Launch either bundle with
`hdc shell aa start -a CheckAbility -b <bundle>`.

1. In the probe, run **Probe direct** and check `PASS direct TCP and UDP`.
2. With a fresh VPN authorization state for the bundle, select **Start VPN**
   in the VPN fixture, decline the system request, and repeat the direct probe.
3. Start again and allow the system request. Check `hilog -x -T MeowTunCheck`
   for the process exemption and successful Core attachment. The fixture
   stops and reattaches the borrowed descriptor, submits a regular-file
   replacement, and checks that the caller still owns both descriptors.
4. In the probe, run **Probe VPN** and check `PASS VPN TCP, UDP and REJECT`.
5. Stop the VPN, check that the platform descriptor survived Core shutdown,
   and verify that `vpn-tun` disappears from `/proc/net/dev` and the direct
   probe succeeds again. Repeat the start, probe and stop cycle.

The host counterpart is `harmony_tun_restores_and_protects` in
`integrations/flclash/tests/mobile_contract.rs`.
