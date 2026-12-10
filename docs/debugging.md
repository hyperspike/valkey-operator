# Debugging the operator with delve

You can run the manager under [delve](https://github.com/go-delve/delve) in a
local cluster and attach to it through `kubectl port-forward`. The debug image
has a manager built with optimizations off and symbols kept
(`-gcflags all="-N -l"`, no `-s -w`), plus a static `dlv` binary. It is for
local clusters only. Delve's API port has no authentication, so never deploy
the image to a shared cluster.

## Build, load and deploy

On Apple silicon, set `GOARCH=arm64` to match minikube's nodes.

```sh
make minikube-load-debug GOARCH=arm64            # MINIKUBE_PROFILE=north by default
make deploy-debug
make debug-port-forward                          # localhost:2345, leave it running
```

`deploy-debug` applies `config/debug`. That overlay on `config/default`
installs the CRDs and RBAC and replaces the manager's container:

- The manager runs as `dlv exec /manager --headless --listen=:2345
  --accept-multiclient --continue -- <manager flags>`. With `--continue` it
  starts reconciling right away, without waiting for a client.
- The liveness probe is removed. While the process is stopped at a breakpoint,
  the health endpoint is stopped too, and the kubelet would restart the pod.
- The memory limit is 512Mi, because an unoptimized build under delve needs
  more memory.

For a cluster other than minikube, push the image to a registry the cluster can
pull from and set `IMG_DEBUG` to its name, for example
`make docker-build-debug deploy-debug IMG_DEBUG=localhost:5000/valkey-operator-debug:dev`
(run `docker push` between the two).

## Attach

From the command line:

```sh
dlv connect localhost:2345
(dlv) break internal/controller/valkey_controller.go:183
(dlv) continue
```

Leave with `quit -c`, which detaches and lets the manager keep running.
A plain `quit` asks whether to kill the process. If you kill it, delve exits,
and the pod restarts.

VS Code (`.vscode/launch.json`):

```json
{
  "name": "Attach to valkey-operator",
  "type": "go",
  "request": "attach",
  "mode": "remote",
  "host": "127.0.0.1",
  "port": 2345
}
```

GoLand: *Run → Edit Configurations → Go Remote*, host `localhost`, port `2345`.

The binary is built without `-trimpath`, so its source paths are the paths on
the machine that built it. When you debug from the same checkout, breakpoints
line up with no path mapping.

## Clean up

`make undeploy` removes the debug deployment the same way it removes the normal
one. To go back to a normal build instead, run `make deploy`.
