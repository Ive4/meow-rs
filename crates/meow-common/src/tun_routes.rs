use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// CIDRs routed into TUN and exceptions removed from those routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunRouteLists {
    pub include: Vec<IpNet>,
    pub exclude: Vec<IpNet>,
}

impl TunRouteLists {
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// Use the default routes when no inclusions are specified, then subtract exclusions.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "preserve the public Vec argument while ipnet aggregates by reference"
    )]
    pub fn routes(&self, defaults: Vec<IpNet>) -> Vec<IpNet> {
        let include = if self.include.is_empty() {
            &defaults
        } else {
            &self.include
        };
        let mut routes = IpNet::aggregate(include);
        for excluded in IpNet::aggregate(&self.exclude) {
            let mut remaining = Vec::new();
            for route in routes {
                subtract(route, excluded, &mut remaining);
            }
            routes = remaining;
        }
        IpNet::aggregate(&routes)
    }
}

fn subtract(route: IpNet, excluded: IpNet, output: &mut Vec<IpNet>) {
    if excluded.contains(&route) {
        return;
    }
    if !route.contains(&excluded) {
        output.push(route);
        return;
    }
    for child in route
        .subnets(route.prefix_len() + 1)
        .expect("a containing route has a more specific subnet")
    {
        subtract(child, excluded, output);
    }
}
