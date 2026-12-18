package cfg

import "time"

var (
	// Default Settings
	DefaultSidecarImage string
	DefaultValkeyImage  string
	DefaultNodes        int32 = 3
	// DefaultNodeStatusRefresh is how often a healthy Valkey is reconciled
	// again to refresh status.nodes and check for config drift.
	DefaultNodeStatusRefresh = 5 * time.Minute
	// DefaultMaxConcurrentUpgrades is how many Valkeys at a time take a
	// change to their pods that comes with the operator.
	DefaultMaxConcurrentUpgrades = 1
)

type Config struct {
	// The default clusterwide prometheus exporter image to use
	SidecarImage string `json:"exporterImage"`
	// The default clusterwide valkey image to use
	ValkeyImage string `json:"valkeyImage"`
	// The default number of nodes to use
	Nodes int32 `json:"nodes"`
	// How often a healthy Valkey is reconciled again so status.nodes and
	// status.configDrift pick up changes that raise no Kubernetes event; 0
	// turns it off.
	NodeStatusRefresh time.Duration `json:"nodeStatusRefresh"`
	// How many Valkeys at a time replace their pods because the operator (or
	// one of the default images) changed, rather than their spec; 0 is no
	// limit.
	MaxConcurrentUpgrades int `json:"maxConcurrentUpgrades"`
	// OperatorVersion is the version of this operator.
	OperatorVersion string `json:"-"`
	// WatchNamespaces are the only namespaces the operator works in. Empty
	// is all of them.
	WatchNamespaces []string `json:"-"`
	// OperatorNamespace is the namespace the operator runs in. Network
	// policies let it reach the Valkey pods. Empty when it runs outside the
	// cluster.
	OperatorNamespace string `json:"-"`
}

func Defaults() *Config {
	return &Config{
		SidecarImage: DefaultSidecarImage,
		ValkeyImage:  DefaultValkeyImage,
		Nodes:        DefaultNodes,

		NodeStatusRefresh:     DefaultNodeStatusRefresh,
		MaxConcurrentUpgrades: DefaultMaxConcurrentUpgrades,
	}
}
