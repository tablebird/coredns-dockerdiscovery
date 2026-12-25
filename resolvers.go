package dockerdiscovery

import (
	"fmt"
	"log"
	"net"
	"strings"

	dockerapi "github.com/fsouza/go-dockerclient"
)

func normalizeContainerName(container *dockerapi.Container) string {
	return strings.TrimLeft(container.Name, "/")
}

// resolvers implements ContainerDomainResolver

type SubDomainContainerNameResolver struct {
	domain string
}

func (resolver SubDomainContainerNameResolver) resolve(container *dockerapi.Container) ([]string, error) {
	var domains []string
	domains = append(domains, fmt.Sprintf("%s.%s", normalizeContainerName(container), resolver.domain))
	return domains, nil
}

type SubDomainHostResolver struct {
	domain string
}

func (resolver SubDomainHostResolver) resolve(container *dockerapi.Container) ([]string, error) {
	var domains []string
	domains = append(domains, fmt.Sprintf("%s.%s", container.Config.Hostname, resolver.domain))
	return domains, nil
}

type LabelResolver struct {
	hostLabel string
}

func (resolver LabelResolver) resolve(container *dockerapi.Container) ([]string, error) {
	var domains []string

	for label, value := range container.Config.Labels {
		if label == resolver.hostLabel {
			domains = append(domains, value)
			break
		}
	}

	return domains, nil
}

// ComposeResolver sets names based on compose labels
type ComposeResolver struct {
	domain string
}

func (resolver ComposeResolver) resolve(container *dockerapi.Container) ([]string, error) {
	var domains []string

	project, pok := container.Config.Labels["com.docker.compose.project"]
	service, sok := container.Config.Labels["com.docker.compose.service"]
	if !pok || !sok {
		return domains, nil
	}

	domain := fmt.Sprintf("%s.%s.%s", service, project, resolver.domain)
	domains = append(domains, domain)

	log.Printf("[docker] Found compose domain for container %s: %s", container.ID[:12], domain)
	return domains, nil
}

type NetworkAliasesResolver struct {
	network string
}

func (resolver NetworkAliasesResolver) resolve(container *dockerapi.Container) ([]string, error) {
	var domains []string

	if resolver.network != "" {
		network, ok := container.NetworkSettings.Networks[resolver.network]
		if ok {
			domains = append(domains, network.Aliases...)
		}
	} else {
		for _, network := range container.NetworkSettings.Networks {
			domains = append(domains, network.Aliases...)
		}
	}

	return domains, nil
}

type NetworkDomainResolver struct {
	network string
	domain  string
}

var _ ContainerDomainResolver = (*NetworkDomainResolver)(nil)

func (resolver *NetworkDomainResolver) resolve(container *dockerapi.Container) ([]string, error) {
	_, ok := resolver.networkAddress(container)
	if !ok {
		return nil, nil
	}

	return []string{resolver.domainName(container)}, nil
}

func (resolver *NetworkDomainResolver) resolveNetworkAddresses(container *dockerapi.Container, domains []string) map[string]containerIP {
	addresses := make(map[string]containerIP)
	if len(domains) == 0 {
		return addresses
	}

	address, ok := resolver.networkAddress(container)
	if !ok {
		return addresses
	}

	for _, domain := range domains {
		addresses[domain] = address
	}

	return addresses
}

func (resolver *NetworkDomainResolver) networkAddress(container *dockerapi.Container) (containerIP, bool) {
	if container.NetworkSettings == nil {
		return containerIP{}, false
	}

	network, ok := container.NetworkSettings.Networks[resolver.network]
	if !ok {
		return containerIP{}, false
	}

	address := containerIP{
		address:  net.ParseIP(network.IPAddress),
		address6: net.ParseIP(network.GlobalIPv6Address),
	}
	if address.address == nil && address.address6 == nil {
		return containerIP{}, false
	}

	return address, true
}

func (resolver *NetworkDomainResolver) domainName(container *dockerapi.Container) string {
	domain := strings.TrimSuffix(resolver.domain, ".")
	return fmt.Sprintf("%s.%s", normalizeContainerName(container), domain)
}
