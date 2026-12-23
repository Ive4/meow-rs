use std::io;
use windows_sys::{
    core::GUID,
    Win32::{
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceIndexToLuid,
                ConvertInterfaceLuidToGuid, FreeInterfaceDnsSettings, GetInterfaceDnsSettings,
                GetIpInterfaceEntry, SetInterfaceDnsSettings, SetIpInterfaceEntry,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
                DNS_SETTING_NAMESERVER, MIB_IPINTERFACE_ROW,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6},
    },
};

#[link(name = "dnsapi")]
// SAFETY: `DnsFlushResolverCache` is exported by Windows `dnsapi.dll` with the
// `system` calling convention, takes no arguments, and returns a Win32 `BOOL`
// (`i32`, non-zero on success).
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

pub(super) struct Native {
    interface: GUID,
}
impl Native {
    pub(super) fn new(index: u32) -> io::Result<Self> {
        let mut luid = NET_LUID_LH::default();
        let mut interface = GUID::from_u128(0);
        // SAFETY: `luid` is a valid, exclusively borrowed out-pointer for
        // `ConvertInterfaceIndexToLuid`.
        check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
        // SAFETY: `luid` was populated by the call above and `interface` is a
        // valid, exclusively borrowed out-pointer.
        check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut interface) })?;
        Ok(Self { interface })
    }
    fn row(&self, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            ..Default::default()
        };
        // SAFETY: `self.interface` is a valid interface GUID and
        // `row.InterfaceLuid` is a valid, exclusively borrowed out-pointer.
        check(unsafe { ConvertInterfaceGuidToLuid(&self.interface, &mut row.InterfaceLuid) })?;
        // SAFETY: `row` is zero-initialized with `Family` and `InterfaceLuid`
        // populated and exclusively borrowed as required by the API.
        check(unsafe { GetIpInterfaceEntry(&mut row) })?;
        Ok(row)
    }
    fn dns_for_family(&mut self, ipv6: bool) -> io::Result<String> {
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: if ipv6 { u64::from(DNS_SETTING_IPV6) } else { 0 },
            ..Default::default()
        };
        // SAFETY: `settings` is zero-initialized with `Version` set to
        // `DNS_INTERFACE_SETTINGS_VERSION1` and `Flags` selecting IPv4 (`0`)
        // or IPv6 (`DNS_SETTING_IPV6`). On success, Windows allocates returned
        // string buffers, which are released via `FreeInterfaceDnsSettings`.
        check(unsafe { GetInterfaceDnsSettings(self.interface, &mut settings) })?;
        let value = if settings.NameServer.is_null() {
            Ok(String::new())
        } else {
            let mut length = 0;
            // SAFETY: On success `GetInterfaceDnsSettings` populates a non-null
            // `NameServer` with a NUL-terminated UTF-16 string; the scan is
            // capped at 32768 code units.
            while length < 32768 && unsafe { *settings.NameServer.add(length) } != 0 {
                length += 1;
            }
            if length == 32768 {
                Err(io::Error::other("Invalid TUN DNS setting"))
            } else {
                // SAFETY: `settings.NameServer` points to `length` initialized
                // UTF-16 code units before the terminator and remains valid
                // until `FreeInterfaceDnsSettings` is called below.
                String::from_utf16(unsafe {
                    std::slice::from_raw_parts(settings.NameServer, length)
                })
                .map_err(io::Error::other)
            }
        };
        // SAFETY: `settings` was populated by a successful call to
        // `GetInterfaceDnsSettings` and has not yet been freed.
        unsafe { FreeInterfaceDnsSettings(&mut settings) };
        value
    }
    fn set_dns_for_family(&mut self, servers: &str, ipv6: bool) -> io::Result<()> {
        let mut value: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
        let flags = if ipv6 {
            u64::from(DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER)
        } else {
            u64::from(DNS_SETTING_NAMESERVER)
        };
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags,
            NameServer: value.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: `settings` has `Version` set to
        // `DNS_INTERFACE_SETTINGS_VERSION1`, `Flags` selecting the target
        // family and `DNS_SETTING_NAMESERVER`, and `NameServer` pointing to
        // the NUL-terminated UTF-16 buffer `value`, which outlives this call.
        check(unsafe { SetInterfaceDnsSettings(self.interface, &settings) })
    }
    fn metric_for_family(&mut self, family: ADDRESS_FAMILY) -> io::Result<(u32, bool)> {
        let row = self.row(family)?;
        Ok((row.Metric, row.UseAutomaticMetric))
    }
    fn set_metric_for_family(
        &mut self,
        family: ADDRESS_FAMILY,
        metric: (u32, bool),
    ) -> io::Result<()> {
        let mut row = self.row(family)?;
        row.Metric = metric.0;
        row.UseAutomaticMetric = metric.1;
        // `GetIpInterfaceEntry` can return a `SitePrefixLength` (notably for
        // IPv4) that `SetIpInterfaceEntry` then rejects.
        row.SitePrefixLength = 0;
        // SAFETY: `row` is the complete row returned by `GetIpInterfaceEntry`
        // above with only `Metric`, `UseAutomaticMetric`, and
        // `SitePrefixLength` modified.
        check(unsafe { SetIpInterfaceEntry(&mut row) })
    }
}

impl super::Port for Native {
    fn dns(&mut self) -> io::Result<String> {
        self.dns_for_family(false)
    }
    fn set_dns(&mut self, servers: &str) -> io::Result<()> {
        self.set_dns_for_family(servers, false)
    }
    fn metric(&mut self) -> io::Result<(u32, bool)> {
        self.metric_for_family(AF_INET)
    }
    fn set_metric(&mut self, metric: (u32, bool)) -> io::Result<()> {
        self.set_metric_for_family(AF_INET, metric)
    }
    fn dns6(&mut self) -> io::Result<String> {
        self.dns_for_family(true)
    }
    fn set_dns6(&mut self, servers: &str) -> io::Result<()> {
        self.set_dns_for_family(servers, true)
    }
    fn metric6(&mut self) -> io::Result<(u32, bool)> {
        self.metric_for_family(AF_INET6)
    }
    fn set_metric6(&mut self, metric: (u32, bool)) -> io::Result<()> {
        self.set_metric_for_family(AF_INET6, metric)
    }
    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: `DnsFlushResolverCache` takes no pointers or aliasing
        // preconditions; a return value of 0 indicates failure recorded in
        // `GetLastError`.
        if unsafe { DnsFlushResolverCache() } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
