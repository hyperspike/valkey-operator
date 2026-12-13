/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"net/http"
	"os"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/controller"
	"hyperspike.io/valkey-operator/internal/crds"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

var (
	Version string
	Commit  string
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(hyperspikeiov1.AddToScheme(scheme))
	utilruntime.Must(monitoringv1.AddToScheme(scheme))
	utilruntime.Must(certv1.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {
	var metricsAddr string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var installCRDs bool
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to: "+
		":8443 for HTTPS, :8080 for HTTP (with --metrics-secure=false), or 0 to disable the metrics server.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager. "+
			"The shipped manifests turn it on: two operators acting on one cluster "+
			"would run failovers and slot migrations against each other.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"Serve the metrics endpoint over HTTPS, and only to callers whose token may get /metrics "+
			"(checked with TokenReview and SubjectAccessReview).")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.BoolVar(&installCRDs, "install-crds", true,
		"Install and upgrade the operator's CustomResourceDefinitions at startup. "+
			"Turn it off when something else manages them, such as OLM. "+
			"With WATCH_NAMESPACE set it is off unless given.")
	// Production logging (JSON, info level, stack traces on errors only);
	// --zap-devel switches to the console format for local runs. Unlike the
	// sidecar's, this logger samples: past 100 copies of a message in a
	// second it keeps every 100th. controller-runtime adds the sampler after
	// every option given here, and only leaves it out at --zap-log-level=2 or
	// more verbose, so that is the way to see every line. The sampler counts
	// a message's text, not its fields, and a reconcile's backoff keeps one
	// Valkey from logging an error that often: a line is dropped only when
	// more than 100 reconciles log the same message within one second.
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	setupLog = setupLog.WithValues("version", Version, "commit", Commit)

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	tlsOpts := []func(*tls.Config){}
	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: tlsOpts,
	})

	namespaces, err := parseNamespaces(os.Getenv(watchNamespacesEnv))
	if err != nil {
		setupLog.Error(err, "unable to tell which namespaces to watch")
		os.Exit(1)
	}
	if len(namespaces) > 0 {
		setupLog.Info("working in these namespaces only", "namespaces", namespaces)
		// The CRDs belong to the whole cluster, where other operators may
		// rely on another version, and a Role can't grant access to them.
		// Asking for it on the command line still does it.
		asked := false
		flag.Visit(func(f *flag.Flag) { asked = asked || f.Name == "install-crds" })
		installCRDs = installCRDs && asked
	}

	ctx := ctrl.SetupSignalHandler()
	restCfg := ctrl.GetConfigOrDie()
	if installCRDs {
		// Before the manager starts, so its caches find the kinds they watch.
		c, err := client.New(restCfg, client.Options{Scheme: scheme})
		if err != nil {
			setupLog.Error(err, "unable to create a client to install the CRDs")
			os.Exit(1)
		}
		if err := crds.Install(ctx, c, Version, setupLog); err != nil {
			setupLog.Error(err, "unable to install the CRDs")
			os.Exit(1)
		}
	}

	metricsOpts := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if secureMetrics {
		// Without a filter, HTTPS only hides the metrics from the wire, not
		// from any pod that can reach the port.
		metricsOpts.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:        scheme,
		Metrics:       metricsOpts,
		WebhookServer: webhookServer,
		Client: client.Options{
			Cache: &client.CacheOptions{DisableFor: controller.UncachedObjects()},
		},
		// The children the Valkey controller watches are listed by label,
		// not cluster-wide.
		Cache: cache.Options{ByObject: controller.CacheByObject(),
			DefaultNamespaces: controller.CacheNamespaces(namespaces)},
		Controller:             config.Controller{ReconciliationTimeout: controller.ReconciliationTimeout},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "4ca2c877.hyperspike.io",
		// Step down as soon as the manager stops, so a rolling update hands
		// over without waiting out the lease. Safe because main returns right
		// after mgr.Start: nothing runs once leadership is given up.
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	ns := operatorNamespace()
	if ns == "" {
		setupLog.Info("operator namespace unknown (set OPERATOR_NAMESPACE outside the cluster): " +
			"using the default settings, and network policies will not let the operator reach the Valkey pods")
	}
	// The manager's client reads through a cache that only starts with the
	// manager, so the ConfigMap is read with a direct client.
	directClient, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		setupLog.Error(err, "unable to create a client")
		os.Exit(1)
	}
	config, err := loadConfig(ctx, directClient, ns, configMapName())
	if err != nil {
		setupLog.Error(err, "unable to load the operator configuration")
		os.Exit(1)
	}
	config.OperatorVersion = Version
	config.WatchNamespaces = namespaces

	if err = (&controller.ValkeyReconciler{
		Client:       mgr.GetClient(),
		Scheme:       mgr.GetScheme(),
		GlobalConfig: config,
		Recorder:     mgr.GetEventRecorder("valkey-controller"),
		APIReader:    mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Valkey")
		os.Exit(1)
	}
	if err = (&controller.ValkeyStreamGroupReconciler{
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		Recorder:  mgr.GetEventRecorder("valkeystreamgroup-controller"),
		APIReader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "ValkeyStreamGroup")
		os.Exit(1)
	}
	if err = (&controller.ValkeyUserReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("valkeyuser-controller"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "ValkeyUser")
		os.Exit(1)
	}
	if err = (&controller.ValkeyBackupReconciler{
		Client:       mgr.GetClient(),
		Scheme:       mgr.GetScheme(),
		Recorder:     mgr.GetEventRecorder("valkeybackup-controller"),
		GlobalConfig: config,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "ValkeyBackup")
		os.Exit(1)
	}
	if err = (&controller.ValkeyScheduledBackupReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("valkeyscheduledbackup-controller"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "ValkeyScheduledBackup")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	// Ready once the informers have synced: before that every reconcile
	// would read an empty cache.
	cacheSynced := func(req *http.Request) error {
		if !mgr.GetCache().WaitForCacheSync(req.Context()) {
			return errors.New("informer caches have not synced")
		}
		return nil
	}
	if err := mgr.AddReadyzCheck("readyz", cacheSynced); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
