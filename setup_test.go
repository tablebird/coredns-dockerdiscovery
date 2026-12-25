package dockerdiscovery

import (
	"fmt"
	"log"
	"net"
	"testing"

	"github.com/coredns/caddy"
	dockerapi "github.com/fsouza/go-dockerclient"
	"github.com/stretchr/testify/assert"
)

type setupDockerDiscoveryTestCase struct {
	configBlock            string
	expectedDockerEndpoint string
	expectedDockerDomain   string
}

func TestConfigDockerDiscovery(t *testing.T) {
	testCases := []setupDockerDiscoveryTestCase{
		setupDockerDiscoveryTestCase{
			"docker",
			defaultDockerEndpoint,
			defaultDockerDomain,
		},
		setupDockerDiscoveryTestCase{
			"docker unix:///var/run/docker.sock.backup",
			"unix:///var/run/docker.sock.backup",
			defaultDockerDomain,
		},
		setupDockerDiscoveryTestCase{
			`docker {
	hostname_domain example.org.
}`,
			defaultDockerEndpoint,
			"example.org.",
		},
		setupDockerDiscoveryTestCase{
			`docker unix:///home/user/docker.sock {
	hostname_domain home.example.org.
}`,
			"unix:///home/user/docker.sock",
			"home.example.org.",
		},
	}

	for _, tc := range testCases {
		c := caddy.NewTestController("dns", tc.configBlock)
		dd, err := createPlugin(c)
		assert.Nil(t, err)
		assert.Equal(t, dd.dockerEndpoint, tc.expectedDockerEndpoint)
	}
}

func TestSetupDockerDiscovery(t *testing.T) {
	networkName := "my_project_network_name"
	c := caddy.NewTestController("dns", fmt.Sprintf(`docker unix:///home/user/docker.sock tcp://192.11.0.1:2375 {
	compose_domain compose.loc
	hostname_domain home.example.org
	domain docker.loc
	domain_group def
	network_aliases %s
}
	docker tcp://192.11.0.1:2375 {
	compose_domain other.loc
	hostname_domain other.example.org
	domain_group tcp
	domain other.loc
	network_aliases %s
}`, networkName, networkName))
	plugins, err := createPlugins(c)

	log.Printf("plugins: %d", len(plugins))
	assert.Nil(t, err)

	var address = net.ParseIP("192.11.0.1")
	var containers = []*dockerapi.Container{
		genContainerDefn(address.String(), networkName, ""),
		genContainerDefn("", networkName, address.String()),
		genContainerDefn(address.String(), networkName, address.String()),
	}

	dd := plugins[0]

	for i := range containers {
		container := containers[i]
		e := dd.updateContainerInfo(container, dd.dockerClients[0])
		assert.Nil(t, e)

		_ = ipOk(t, dd, "myproject.loc.", address)
		_ = ipOk(t, dd, "def-myproject.loc.", address)
		ipNotOk(t, dd, "defmyproject.loc.")
		ipNotOk(t, dd, "wrong.loc.")
		_ = ipOk(t, dd, "nginx.home.example.org.", address)
		_ = ipOk(t, dd, "def-nginx.home.example.org.", address)
		ipNotOk(t, dd, "wrong.home.example.org.")
		_ = ipOk(t, dd, "label-host.loc.", address)
		_ = ipOk(t, dd, "def-label-host.loc.", address)
		_ = ipOk(t, dd, "cservice.cproject.compose.loc.", address)
		_ = ipOk(t, dd, "def-cservice.cproject.compose.loc.", address)

		containerInfo := ipOk(t, dd, fmt.Sprintf("%s.docker.loc.", container.Name), address)
		assert.Equal(t, container.Name, containerInfo.container.Name)
	}

	dd2 := plugins[1]

	for i := range containers {
		container := containers[i]
		e := dd2.updateContainerInfo(container, dd2.dockerClients[0])
		assert.Nil(t, e)

		_ = ipOk(t, dd2, "myproject.loc.", address)
		_ = ipOk(t, dd2, "tcp-myproject.loc.", address)
		ipNotOk(t, dd2, "tcpmyproject.loc.")
		ipNotOk(t, dd2, "wrong.loc.")
		_ = ipOk(t, dd2, "nginx.other.example.org.", address)
		_ = ipOk(t, dd2, "tcp-nginx.other.example.org.", address)
		ipNotOk(t, dd2, "wrong.other.example.org.")
		_ = ipOk(t, dd2, "label-host.loc.", address)
		_ = ipOk(t, dd2, "tcp-label-host.loc.", address)
		_ = ipOk(t, dd2, "cservice.cproject.other.loc.", address)
		_ = ipOk(t, dd2, "tcp-cservice.cproject.other.loc.", address)

		containerInfo := ipOk(t, dd2, fmt.Sprintf("%s.other.loc.", container.Name), address)
		assert.Equal(t, container.Name, containerInfo.container.Name)
	}
}

func TestMultipleNetworksDockerDiscovery(t *testing.T) {
	networkName := "my_project_network_name"
	address := net.ParseIP("192.11.0.1")
	expectedAddress := net.ParseIP("9.14.1.30")
	expectedNet := "inquisition"

	c := caddy.NewTestController("dns", fmt.Sprintf(`docker unix:///home/user/docker.sock {
	compose_domain compose.loc
	hostname_domain home.example.org
	domain docker.loc
	network_aliases %s
	network_domain %s=network-a.lan
	network_domain inquisition=network-b.lan
}`, networkName, networkName))
	plugins, err := createPlugins(c)

	log.Printf("plugins: %d", len(plugins))

	if !assert.NoError(t, err) {
		return
	}
	dd := plugins[0]

	// generate a configuration; tweak to add a second network
	container := genContainerDefn("", networkName, address.String())
	container.NetworkSettings.Networks[expectedNet] = dockerapi.ContainerNetwork{
		Aliases:   []string{"myproject.loc"},
		IPAddress: expectedAddress.String(),
	}
	container.Name = "co"

	err = dd.updateContainerInfo(container, dd.dockerClients[0])
	log.Printf("err: %v", err)
	assert.Nil(t, err)

	_ = ipOk(t, dd, "co.network-a.lan.", address)
	_ = ipOk(t, dd, "co.network-b.lan.", expectedAddress)
	ipNotOk(t, dd, "label-host.loc.")

	// now, update for the label and try this again

	container.Config.Labels["coredns.dockerdiscovery.network"] = expectedNet
	err = dd.updateContainerInfo(container, dd.dockerClients[0])
	assert.Nil(t, err)

	_ = ipOk(t, dd, "label-host.loc.", expectedAddress)
	_ = ipOk(t, dd, "co.network-a.lan.", address)
	_ = ipOk(t, dd, "co.network-b.lan.", expectedAddress)

	return
}

// simple check
func ipOk(t *testing.T, dd *DockerDiscovery, domain string, address net.IP) *ContainerInfo {

	containerInfo, e := dd.containerInfoByDomain(domain)
	assert.Nil(t, e)
	assert.NotNil(t, containerInfo)

	// check as strings here, for us poor mortals
	assert.Equal(t, address.String(), containerInfo[0].address.String())

	return containerInfo[0]
}

// simple check
func ipNotOk(t *testing.T, dd *DockerDiscovery, domain string) {

	containerInfo, e := dd.containerInfoByDomain(domain)
	assert.Nil(t, e)
	assert.Nil(t, containerInfo)

	return
}

// string, not net.IP, as 1) we're test, 2) the underling struct is a string,
// and 3) we may want something odd here
func genContainerDefn(nsAddress string, netMode string, netAddress string) *dockerapi.Container {
	container := &dockerapi.Container{
		ID:   "fa155d6fd141e29256c286070d2d44b3f45f1e46822578f1e7d66c1e7981e6c7",
		Name: "evil_ptolemy",
		Config: &dockerapi.Config{
			Hostname: "nginx",
			Labels: map[string]string{
				"coredns.dockerdiscovery.host": "label-host.loc",
				"com.docker.compose.project":   "cproject",
				"com.docker.compose.service":   "cservice",
			},
		},
		HostConfig: &dockerapi.HostConfig{
			NetworkMode: netMode,
		},
		NetworkSettings: &dockerapi.NetworkSettings{
			IPAddress: nsAddress,
			Networks: map[string]dockerapi.ContainerNetwork{
				netMode: dockerapi.ContainerNetwork{
					Aliases:   []string{"myproject.loc"},
					IPAddress: netAddress,
				},
			},
		},
	}

	return container
}
