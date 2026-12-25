package dockerdiscovery

import (
	"strconv"
	"strings"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"

	dockerapi "github.com/fsouza/go-dockerclient"

	"github.com/coredns/caddy"
)

const defaultDockerEndpoint = "unix:///var/run/docker.sock"
const defaultDockerDomain = "docker.local"

func init() {
	caddy.RegisterPlugin("docker", caddy.Plugin{
		ServerType: "dns",
		Action:     setup,
	})
}

func createPlugins(c *caddy.Controller) ([]*DockerDiscovery, error) {
	plugins := make([]*DockerDiscovery, 0)

	for c.Next() {

		dd, err := createPlugin(c)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, dd)
	}

	if len(plugins) == 0 {
		return nil, c.Errf("no docker discovery plugins configured")
	}

	return plugins, nil
}

// TODO(kevinjqiu): add docker endpoint verification
func createPlugin(c *caddy.Controller) (*DockerDiscovery, error) {
	dd := NewDockerDiscovery(defaultDockerEndpoint)
	labelResolver := &LabelResolver{hostLabel: "coredns.dockerdiscovery.host"}
	dd.resolvers = append(dd.resolvers, labelResolver)

	args := c.RemainingArgs()

	dd.dockerEndpoint = args

	for c.NextBlock() {
		var value = c.Val()
		switch value {
		case "domain":
			var resolver = &SubDomainContainerNameResolver{
				domain: defaultDockerDomain,
			}
			dd.resolvers = append(dd.resolvers, resolver)
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			resolver.domain = c.Val()
		case "hostname_domain":
			var resolver = &SubDomainHostResolver{
				domain: defaultDockerDomain,
			}
			dd.resolvers = append(dd.resolvers, resolver)
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			resolver.domain = c.Val()
		case "compose_domain":
			var resolver = &ComposeResolver{
				domain: defaultDockerDomain,
			}
			dd.resolvers = append(dd.resolvers, resolver)
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			resolver.domain = c.Val()
		case "domain_group":
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			dd.group = c.Val()
		case "network_aliases":
			var resolver = &NetworkAliasesResolver{
				network: "",
			}
			dd.resolvers = append(dd.resolvers, resolver)
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			resolver.network = c.Val()
		case "network_domain":
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			network, domain, ok := strings.Cut(c.Val(), "=")
			if !ok || network == "" || domain == "" {
				return dd, c.Errf("network_domain must be specified as NETWORK=DOMAIN")
			}
			dd.resolvers = append(dd.resolvers, &NetworkDomainResolver{
				network: network,
				domain:  domain,
			})
		case "label":
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			labelResolver.hostLabel = c.Val()
		case "ttl":
			if !c.NextArg() {
				return dd, c.ArgErr()
			}
			ttl, err := strconv.ParseUint(c.Val(), 10, 32)
			if err != nil {
				return dd, err
			}
			if ttl > 0 {
				dd.ttl = uint32(ttl)
			}
		default:
			return dd, c.Errf("unknown property: '%s'", c.Val())
		}
	}

	size := len(dd.dockerEndpoint)

	dockerClients := make([]*dockerapi.Client, size)

	for i := 0; i < size; i++ {
		var dockerClient, err = dockerapi.NewClient(dd.dockerEndpoint[i])
		if err != nil {
			return dd, err
		}
		dockerClients[i] = dockerClient
	}
	dd.dockerClients = dockerClients
	dd.start()
	return dd, nil
}

func setup(c *caddy.Controller) error {
	plugins, err := createPlugins(c)
	if err != nil {
		return err
	}

	config := dnsserver.GetConfig(c)

	for i := 0; i < len(plugins); i++ {
		dd := plugins[i]
		config.AddPlugin(func(next plugin.Handler) plugin.Handler {
			dd.Next = next
			return dd
		})

	}

	return nil
}
