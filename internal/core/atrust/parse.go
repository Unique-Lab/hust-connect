// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"encoding/json"
	"strings"
	"sync/atomic"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type ClientResource struct {
	Generation     uint64   `json:"-"`
	DNSServers     []string `json:"-"`
	NodeGroupCount int      `json:"-"`
	nodes          nodeCatalog
	Data           struct {
		AppList struct {
			Data struct {
				AppInfo []struct {
					Apps []ResourceApp
				}

				Config struct {
					NodeGroupConf struct {
						MajorNodeGroup struct {
							ID string
						}
						NodeGroupList []struct {
							AddressInfo []struct {
								Address string
								Type    string
							}
							ID string
						}
					}
				}
			}
		}

		SDPPolicy struct {
			Data struct {
				ClientOption struct {
					DNSOption struct {
						FirstDNS  string
						SecondDNS string
					}

					DNSOptionV2 struct {
						FirstDNS  string
						SecondDNS string
					}
				}
			}
		}
	}
}

type ResourceApp struct {
	ID              string
	NodeGroupID     string
	AccessModel     string
	EnableTCPPrefL3 bool
	AddrPretend     any `json:"addrPretend"`
	AddressList     []ResourceAddress
}

type ResourceAddress struct {
	Protocol string
	Port     string
	Host     string
	IP       []string
}

var resourceGeneration atomic.Uint64

// ParseResource decodes a single gateway policy response.
func ParseResource(resource []byte, server string) (*ClientResource, error) {
	generation := resourceGeneration.Add(1)
	var clientResource ClientResource
	if err := json.Unmarshal(resource, &clientResource); err != nil {
		log.RouteDebugf("stage=policy_parse generation=%d status=failed reason=invalid_json", generation)
		return nil, err
	}

	dnsOption := clientResource.Data.SDPPolicy.Data.ClientOption.DNSOption
	if dnsOption.FirstDNS == "" && dnsOption.SecondDNS == "" {
		dnsOption = clientResource.Data.SDPPolicy.Data.ClientOption.DNSOptionV2
	}
	for _, server := range []string{dnsOption.FirstDNS, dnsOption.SecondDNS} {
		if server != "" {
			clientResource.DNSServers = append(clientResource.DNSServers, server)
		}
	}
	clientResource.Generation = generation
	clientResource.nodes = clientResource.nodeCatalog(server)
	clientResource.NodeGroupCount = len(clientResource.nodes.groups)
	return &clientResource, nil
}

type nodeCatalog struct {
	major  string
	groups map[string]NodeGroup
}

func (r *ClientResource) nodeCatalog(server string) nodeCatalog {
	conf := r.Data.AppList.Data.Config.NodeGroupConf
	nodes := nodeCatalog{major: conf.MajorNodeGroup.ID, groups: make(map[string]NodeGroup, len(conf.NodeGroupList))}
	for _, nodeGroup := range conf.NodeGroupList {
		addresses := NodeGroup{}
		for _, addressInfo := range nodeGroup.AddressInfo {
			address := addressInfo.Address
			if address == "{{sdpcHost}}" {
				address = server
			}
			address, ok := normalizeNodeAddress(address)
			if !ok {
				log.RouteDebugf("stage=policy_node generation=%d reason=invalid_address", r.Generation)
				continue
			}
			switch strings.ToLower(addressInfo.Type) {
			case "wan":
				addresses.WAN = append(addresses.WAN, address)
			case "lan":
				addresses.LAN = append(addresses.LAN, address)
			default:
				log.RouteDebugf("stage=policy_node generation=%d reason=unsupported_type", r.Generation)
			}
		}
		nodes.groups[nodeGroup.ID] = addresses
	}

	return nodes
}
