package cfg

import "time"

var (
	// Default Settings
	DefaultSidecarImage string
	DefaultValkeyImage  string
	DefaultNodes        int32 = 3
	// DefaultNodeStatusRefresh is how often a healthy Valkey is reconciled
	// again to refresh status.nodes.
	DefaultNodeStatusRefresh = 5 * time.Minute
)

type Config struct {
	// The default clusterwide prometheus exporter image to use
	SidecarImage string `json:"exporterImage"`
	// The default clusterwide valkey image to use
	ValkeyImage string `json:"valkeyImage"`
	// The default number of nodes to use
	Nodes int32 `json:"nodes"`
	// How often a healthy Valkey is reconciled again so status.nodes picks
	// up changes that raise no Kubernetes event; 0 turns it off.
	NodeStatusRefresh time.Duration `json:"nodeStatusRefresh"`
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

		NodeStatusRefresh: DefaultNodeStatusRefresh,
	}
}
