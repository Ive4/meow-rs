use std::{io, net::IpAddr};

#[cfg(target_os = "windows")]
#[path = "windows_dns_native.rs"]
mod native;

/// Interface metric installed on the owned Windows TUN adapter while DNS guard
/// is active. Using `1` instead of boundary value `0` avoids Windows metric-0
/// auto-metric ambiguity while remaining strictly higher priority than
/// Tailscale (`5`) and typical physical NICs (`25`/`35`).
const TUN_INTERFACE_METRIC: (u32, bool) = (1, false);

trait Port {
    fn dns(&mut self) -> io::Result<String>;
    fn set_dns(&mut self, servers: &str) -> io::Result<()>;
    fn metric(&mut self) -> io::Result<(u32, bool)>;
    fn set_metric(&mut self, metric: (u32, bool)) -> io::Result<()>;
    fn dns6(&mut self) -> io::Result<String>;
    fn set_dns6(&mut self, servers: &str) -> io::Result<()>;
    fn metric6(&mut self) -> io::Result<(u32, bool)>;
    fn set_metric6(&mut self, metric: (u32, bool)) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
}

struct FamilyState {
    previous_dns: String,
    previous_metric: (u32, bool),
    installed: String,
}

struct Scope<P: Port> {
    port: P,
    v4: FamilyState,
    v6: Option<FamilyState>,
}

impl<P: Port> Scope<P> {
    fn setup(mut port: P, address: IpAddr, ipv6_dns: Option<IpAddr>) -> io::Result<Self> {
        if matches!(ipv6_dns, Some(IpAddr::V4(_))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 DNS address must be an IPv6 address",
            ));
        }
        let previous_dns = port.dns()?;
        let previous_metric = port.metric()?;
        let mut scope = Self {
            port,
            v4: FamilyState {
                previous_dns,
                previous_metric,
                installed: address.to_string(),
            },
            v6: None,
        };
        scope.port.set_dns(&scope.v4.installed)?;
        scope.port.set_metric(TUN_INTERFACE_METRIC)?;
        if let Some(v6_addr) = ipv6_dns {
            let previous_dns6 = scope.port.dns6()?;
            let previous_metric6 = scope.port.metric6()?;
            let installed6 = v6_addr.to_string();
            scope.v6 = Some(FamilyState {
                previous_dns: previous_dns6,
                previous_metric: previous_metric6,
                installed: installed6,
            });
            if let Some(v6) = &scope.v6 {
                scope.port.set_dns6(&v6.installed)?;
            }
            scope.port.set_metric6(TUN_INTERFACE_METRIC)?;
        }
        scope.port.flush()?;
        Ok(scope)
    }
}

impl<P: Port> Drop for Scope<P> {
    fn drop(&mut self) {
        let mut first_error: Option<io::Error> = None;
        let mut record = |error: io::Error| {
            first_error.get_or_insert(error);
        };

        match self.port.dns() {
            Ok(current) if current == self.v4.installed => {
                if let Err(error) = self.port.set_dns(&self.v4.previous_dns) {
                    record(error);
                }
            }
            Ok(_) => {}
            Err(error) => record(error),
        }
        match self.port.metric() {
            Ok(current) if current == TUN_INTERFACE_METRIC => {
                if let Err(error) = self.port.set_metric(self.v4.previous_metric) {
                    record(error);
                }
            }
            Ok(_) => {}
            Err(error) => record(error),
        }
        if let Some(v6) = &self.v6 {
            match self.port.dns6() {
                Ok(current) if current == v6.installed => {
                    if let Err(error) = self.port.set_dns6(&v6.previous_dns) {
                        record(error);
                    }
                }
                Ok(_) => {}
                Err(error) => record(error),
            }
            match self.port.metric6() {
                Ok(current) if current == TUN_INTERFACE_METRIC => {
                    if let Err(error) = self.port.set_metric6(v6.previous_metric) {
                        record(error);
                    }
                }
                Ok(_) => {}
                Err(error) => record(error),
            }
        }
        if let Some(error) = first_error {
            tracing::warn!("TUN adapter DNS cleanup failed: {error}");
        }
        if let Err(error) = self.port.flush() {
            tracing::warn!("TUN DNS cache flush failed: {error}");
        }
    }
}

#[cfg(target_os = "windows")]
pub(super) struct DnsGuard {
    _scope: Scope<native::Native>,
}
#[cfg(target_os = "windows")]
impl DnsGuard {
    pub(super) fn setup(
        interface: u32,
        address: IpAddr,
        ipv6_dns: Option<IpAddr>,
    ) -> io::Result<Self> {
        Ok(Self {
            _scope: Scope::setup(native::Native::new(interface)?, address, ipv6_dns)?,
        })
    }
}

#[cfg(all(target_os = "windows", test))]
#[test]
#[ignore = "Uses a separately created, disconnected MeowDNS-Test-* adapter"]
fn native_dns_changes_only_the_owned_test_adapter() {
    let index: u32 = std::env::var("MEOW_DNS_TEST_INTERFACE")
        .unwrap()
        .parse()
        .unwrap();
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-NetAdapter -InterfaceIndex {index}).Name"),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout)
        .trim()
        .starts_with("MeowDNS-Test-"));
    let mut port = native::Native::new(index).unwrap();
    let original_dns = port.dns().unwrap();
    let original_metric = port.metric().unwrap();
    for previous in ["", "1.1.1.1,8.8.8.8"] {
        port.set_dns(previous).unwrap();
        let guard = DnsGuard::setup(index, "198.18.0.2".parse().unwrap(), None).unwrap();
        assert_eq!(port.dns().unwrap(), "198.18.0.2");
        assert_eq!(port.metric().unwrap(), TUN_INTERFACE_METRIC);
        drop(guard);
        assert_eq!(port.dns().unwrap(), previous);
        assert_eq!(port.metric().unwrap(), original_metric);
    }
    let guard = DnsGuard::setup(index, "198.18.0.2".parse().unwrap(), None).unwrap();
    port.set_dns("9.9.9.9").unwrap();
    drop(guard);
    assert_eq!(port.dns().unwrap(), "9.9.9.9");
    port.set_dns(&original_dns).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct AdapterState {
        v4_dns: String,
        v4_metric: (u32, bool),
        v6_dns: String,
        v6_metric: (u32, bool),
        flushes: usize,
        calls: Vec<&'static str>,
        fail_dns: bool,
        fail_set_metric: bool,
        fail_dns6: bool,
        fail_metric6: bool,
        fail_set_dns6: bool,
        fail_set_metric6: bool,
        fail_flush: bool,
    }

    impl AdapterState {
        fn new(
            v4_dns: &str,
            v4_metric: (u32, bool),
            v6_dns: &str,
            v6_metric: (u32, bool),
        ) -> Rc<RefCell<Self>> {
            Rc::new(RefCell::new(Self {
                v4_dns: v4_dns.into(),
                v4_metric,
                v6_dns: v6_dns.into(),
                v6_metric,
                ..Self::default()
            }))
        }
    }

    #[derive(Clone)]
    struct Recording(Rc<RefCell<AdapterState>>);
    impl Port for Recording {
        fn dns(&mut self) -> io::Result<String> {
            let mut state = self.0.borrow_mut();
            state.calls.push("dns");
            if state.fail_dns {
                return Err(io::Error::other("dns read failed"));
            }
            Ok(state.v4_dns.clone())
        }
        fn set_dns(&mut self, servers: &str) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.calls.push("set_dns");
            state.v4_dns = servers.into();
            Ok(())
        }
        fn metric(&mut self) -> io::Result<(u32, bool)> {
            let mut state = self.0.borrow_mut();
            state.calls.push("metric");
            Ok(state.v4_metric)
        }
        fn set_metric(&mut self, value: (u32, bool)) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.calls.push("set_metric");
            if state.fail_set_metric {
                return Err(io::Error::other("denied"));
            }
            state.v4_metric = value;
            Ok(())
        }
        fn dns6(&mut self) -> io::Result<String> {
            let mut state = self.0.borrow_mut();
            state.calls.push("dns6");
            if state.fail_dns6 {
                return Err(io::Error::other("dns6 read failed"));
            }
            Ok(state.v6_dns.clone())
        }
        fn set_dns6(&mut self, servers: &str) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.calls.push("set_dns6");
            if state.fail_set_dns6 {
                return Err(io::Error::other("dns6 write failed"));
            }
            state.v6_dns = servers.into();
            Ok(())
        }
        fn metric6(&mut self) -> io::Result<(u32, bool)> {
            let mut state = self.0.borrow_mut();
            state.calls.push("metric6");
            if state.fail_metric6 {
                return Err(io::Error::other("metric6 read failed"));
            }
            Ok(state.v6_metric)
        }
        fn set_metric6(&mut self, value: (u32, bool)) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.calls.push("set_metric6");
            if state.fail_set_metric6 {
                return Err(io::Error::other("metric6 write failed"));
            }
            state.v6_metric = value;
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.calls.push("flush");
            state.flushes += 1;
            if state.fail_flush {
                return Err(io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    fn v4_dns() -> IpAddr {
        "198.18.0.2".parse().unwrap()
    }

    fn v6_dns() -> IpAddr {
        "fdfe:dcba:9876::2".parse().unwrap()
    }

    #[test]
    fn owned_adapter_dns_and_metric_restore_for_dhcp_and_static() {
        for previous in ["", "1.1.1.1,8.8.8.8"] {
            let state = AdapterState::new(previous, (35, true), "2606:4700:4700::1111", (45, true));
            let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), None).unwrap();
            {
                let borrowed = state.borrow();
                assert_eq!(borrowed.v4_dns, "198.18.0.2");
                assert_eq!(borrowed.v4_metric, TUN_INTERFACE_METRIC);
                assert_eq!(borrowed.v6_dns, "2606:4700:4700::1111");
                assert_eq!(borrowed.v6_metric, (45, true));
                assert_eq!(borrowed.flushes, 1);
                assert!(
                    !borrowed.calls.iter().any(|c| c.ends_with('6')),
                    "v4-only setup must not touch IPv6: {:?}",
                    borrowed.calls
                );
            }
            drop(guard);
            let borrowed = state.borrow();
            assert_eq!(borrowed.v4_dns, previous);
            assert_eq!(borrowed.v4_metric, (35, true));
            assert_eq!(borrowed.v6_dns, "2606:4700:4700::1111");
            assert_eq!(borrowed.v6_metric, (45, true));
            assert_eq!(borrowed.flushes, 2);
            assert!(
                !borrowed.calls.iter().any(|c| c.ends_with('6')),
                "v4-only drop must not touch IPv6: {:?}",
                borrowed.calls
            );
        }
    }

    #[test]
    fn dual_stack_dns_and_metric_restore_for_dhcp_and_static() {
        for (prev_v4, prev_v6) in [
            ("", ""),
            (
                "1.1.1.1,8.8.8.8",
                "2606:4700:4700::1111,2001:4860:4860::8888",
            ),
        ] {
            let state = AdapterState::new(prev_v4, (35, true), prev_v6, (45, true));
            let guard =
                Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).unwrap();
            {
                let borrowed = state.borrow();
                assert_eq!(borrowed.v4_dns, "198.18.0.2");
                assert_eq!(borrowed.v4_metric, TUN_INTERFACE_METRIC);
                assert_eq!(borrowed.v6_dns, "fdfe:dcba:9876::2");
                assert_eq!(borrowed.v6_metric, TUN_INTERFACE_METRIC);
                assert_eq!(borrowed.flushes, 1);
            }
            drop(guard);
            let borrowed = state.borrow();
            assert_eq!(borrowed.v4_dns, prev_v4);
            assert_eq!(borrowed.v4_metric, (35, true));
            assert_eq!(borrowed.v6_dns, prev_v6);
            assert_eq!(borrowed.v6_metric, (45, true));
            assert_eq!(borrowed.flushes, 2);
        }
    }

    #[test]
    fn partial_setup_rolls_back_v4_and_v6() {
        let state = AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
        state.borrow_mut().fail_set_metric = true;
        assert!(Scope::setup(Recording(Rc::clone(&state)), v4_dns(), None).is_err());
        assert_eq!(state.borrow().v4_dns, "1.1.1.1");
        assert_eq!(state.borrow().v4_metric, (35, true));
        assert_eq!(state.borrow().flushes, 1);

        type FailHook = fn(&mut AdapterState);
        let failure_modes: [(&str, FailHook); 5] = [
            ("dns6 read", |s| s.fail_dns6 = true),
            ("metric6 read", |s| s.fail_metric6 = true),
            ("set_dns6", |s| s.fail_set_dns6 = true),
            ("set_metric6", |s| s.fail_set_metric6 = true),
            ("flush", |s| s.fail_flush = true),
        ];
        for (label, inject) in failure_modes {
            let state =
                AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
            inject(&mut state.borrow_mut());
            assert!(
                Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).is_err(),
                "{label} failure should fail setup"
            );
            let borrowed = state.borrow();
            assert_eq!(borrowed.v4_dns, "1.1.1.1", "{label}: v4 DNS must roll back");
            assert_eq!(
                borrowed.v4_metric,
                (35, true),
                "{label}: v4 metric must roll back"
            );
            assert_eq!(
                borrowed.v6_dns, "2606:4700:4700::1111",
                "{label}: v6 DNS must roll back"
            );
            assert_eq!(
                borrowed.v6_metric,
                (45, true),
                "{label}: v6 metric must roll back"
            );
            assert!(
                borrowed.flushes >= 1,
                "{label}: DNS cache flush must run on rollback"
            );
        }
    }

    #[test]
    fn rejects_ipv4_address_in_ipv6_dns_slot() {
        let state = AdapterState::new("1.1.1.1", (35, true), "", (45, true));
        let err = Scope::setup(
            Recording(Rc::clone(&state)),
            v4_dns(),
            Some("198.18.0.3".parse().unwrap()),
        )
        .err()
        .expect("IPv4 address must be rejected for ipv6_dns");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn manual_adapter_changes_survive_independently() {
        // v4-only: both edited externally.
        let state = AdapterState::new("1.1.1.1", (35, true), "", (45, true));
        let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), None).unwrap();
        state.borrow_mut().v4_dns = "9.9.9.9".into();
        state.borrow_mut().v4_metric = (9, false);
        drop(guard);
        assert_eq!(state.borrow().v4_dns, "9.9.9.9");
        assert_eq!(state.borrow().v4_metric, (9, false));

        // Dual-stack: external v4 DNS edit must not prevent restoring v4 metric, v6 DNS, or v6 metric.
        let state = AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
        let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).unwrap();
        state.borrow_mut().v4_dns = "9.9.9.9".into();
        drop(guard);
        assert_eq!(state.borrow().v4_dns, "9.9.9.9");
        assert_eq!(state.borrow().v4_metric, (35, true));
        assert_eq!(state.borrow().v6_dns, "2606:4700:4700::1111");
        assert_eq!(state.borrow().v6_metric, (45, true));
        assert_eq!(state.borrow().flushes, 2);

        // Dual-stack: external v6 DNS edit must not prevent restoring v4 DNS, v4 metric, or v6 metric.
        let state = AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
        let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).unwrap();
        state.borrow_mut().v6_dns = "2001:db8::9".into();
        drop(guard);
        assert_eq!(state.borrow().v4_dns, "1.1.1.1");
        assert_eq!(state.borrow().v4_metric, (35, true));
        assert_eq!(state.borrow().v6_dns, "2001:db8::9");
        assert_eq!(state.borrow().v6_metric, (45, true));
        assert_eq!(state.borrow().flushes, 2);

        // Dual-stack: external v4 metric + v6 metric edits survive while both DNS values restore.
        let state = AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
        let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).unwrap();
        state.borrow_mut().v4_metric = (9, false);
        state.borrow_mut().v6_metric = (11, false);
        drop(guard);
        assert_eq!(state.borrow().v4_dns, "1.1.1.1");
        assert_eq!(state.borrow().v4_metric, (9, false));
        assert_eq!(state.borrow().v6_dns, "2606:4700:4700::1111");
        assert_eq!(state.borrow().v6_metric, (11, false));
        assert_eq!(state.borrow().flushes, 2);
    }

    #[test]
    fn restore_continues_after_one_family_read_error() {
        let state = AdapterState::new("1.1.1.1", (35, true), "2606:4700:4700::1111", (45, true));
        let guard = Scope::setup(Recording(Rc::clone(&state)), v4_dns(), Some(v6_dns())).unwrap();
        state.borrow_mut().fail_dns = true;
        drop(guard);
        assert_eq!(state.borrow().v4_dns, "198.18.0.2");
        assert_eq!(state.borrow().v4_metric, (35, true));
        assert_eq!(state.borrow().v6_dns, "2606:4700:4700::1111");
        assert_eq!(state.borrow().v6_metric, (45, true));
        assert_eq!(state.borrow().flushes, 2);
    }
}
