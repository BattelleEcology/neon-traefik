---
title: "Traefik Health Check Documentation"
description: "In Traefik Proxy, CLI & Ping lets you check the health of your Traefik instances. Read the technical documentation for configuration examples and options."
---

# CLI & Ping

Checking the Health of your Traefik Instances
{: .subtitle }

## CLI

The CLI can be used to make a request to the `/ping` endpoint to check the health of Traefik. Its exit status is `0` if Traefik is healthy and `1` otherwise.

This can be used with [HEALTHCHECK](https://docs.docker.com/reference/dockerfile#healthcheck) instruction or any other health check orchestration mechanism.

### Usage 

```sh
traefik healthcheck [command] [flags] [arguments]
```

Example:

```sh
$ traefik healthcheck
OK: http://:8082/ping
```

## Ping

The `/ping` health-check URL is enabled with the command-line `--ping` or config file option `[ping]`.

The entryPoint where the `/ping` is active can be customized with the `entryPoint` option,
whose default value is `traefik` (port `8080`).

| Path    | Method        | Description                                                                                         |
|---------|---------------|-----------------------------------------------------------------------------------------------------|
| <a id="opt-ping" href="#opt-ping" title="#opt-ping">`/ping`</a> | `GET`, `HEAD` | An endpoint to check for Traefik process liveness. Return a code `200` with the content: `OK` |

### Configuration Example

To enable the API handler:

```yaml tab="File (YAML)"
ping: {}
```

```toml tab="File (TOML)"
[ping]
```

```bash tab="CLI"
--ping=true
```

### Configuration Options

| Field | Description                                               | Default              | Required |
|:------|:----------------------------------------------------------|:---------------------|:---------|
| <a id="opt-ping-entryPoint" href="#opt-ping-entryPoint" title="#opt-ping-entryPoint">`ping.entryPoint`</a> | Enables `/ping` on a dedicated EntryPoint. | traefik  | No   |
| <a id="opt-ping-manualRouting" href="#opt-ping-manualRouting" title="#opt-ping-manualRouting">`ping.manualRouting`</a> | Disables the default internal router in order to allow one to create a custom router for the `ping@internal` service when set to `true`. | false | No   |
| <a id="opt-ping-terminatingStatusCode" href="#opt-ping-terminatingStatusCode" title="#opt-ping-terminatingStatusCode">`ping.terminatingStatusCode`</a> | Defines the status code for the ping handler during a graceful shut down. See more information [here](#terminatingstatuscode) | 503 | No   |

#### `terminatingStatusCode`

During the period in which Traefik is gracefully shutting down, the ping handler
returns a `503` status code by default.  
If Traefik is behind, for example a load-balancer
doing health checks (such as the Kubernetes LivenessProbe), another code might
be expected as the signal for graceful termination.  
In that case, the terminatingStatusCode can be used to set the code returned by the ping
handler during termination.

```yaml tab="File (YAML)"
ping:
  terminatingStatusCode: 204
```

```toml tab="File (TOML)"
[ping]
  terminatingStatusCode = 204
```

```bash tab="CLI"
--ping.terminatingStatusCode=204
```

## Ready

Enable the `/ready` readiness URL with the command-line `--ready` or the config file option `[ready]`.

The `entryPoint` option sets the entry point that serves `/ready`, and defaults to `traefik` (port `8080`).

| Path    | Method        | Description                                                                                         |
|---------|---------------|-----------------------------------------------------------------------------------------------------|
| <a id="opt-ready" href="#opt-ready" title="#opt-ready">`/ready`</a> | `GET`, `HEAD` | An endpoint to check whether Traefik has applied the initial routing configuration of its providers. Returns a code `200` once Traefik is ready, and a code `503` otherwise. |

Traefik is ready once each provider that loads routing configuration at startup has sent its initial routing configuration, and Traefik has applied that configuration to its routers.
Traefik checks readiness at startup only. Once `/ready` returns `200`, later changes of the routing configuration don't make it return `503` again.
During a graceful shutdown, `/ready` returns `503`, so that load balancers stop sending requests to Traefik.

In Kubernetes, use `/ready` as the readiness probe of the Traefik pods,
so that a pod receives requests only once it has loaded the routing configuration from the Kubernetes resources:

```yaml
readinessProbe:
  httpGet:
    path: /ready
    port: 8080
```

### Configuration Example

```yaml tab="File (YAML)"
ready: {}
```

```toml tab="File (TOML)"
[ready]
```

```bash tab="CLI"
--ready=true
```

### Configuration Options

| Field | Description | Default | Required |
|:------|:------------|:--------|:---------|
| <a id="opt-ready-entryPoint" href="#opt-ready-entryPoint" title="#opt-ready-entryPoint">`ready.entryPoint`</a> | Name of the entry point that serves `/ready`, for example `traefik`. | traefik | No |
| <a id="opt-ready-manualRouting" href="#opt-ready-manualRouting" title="#opt-ready-manualRouting">`ready.manualRouting`</a> | Disables the default `/ready` router when set to `true`, so that you can define your own router for the `ready@internal` service. | false | No |

### Providers Traefik Waits For

Traefik waits for the initial routing configuration of the following providers, when they're enabled:
Kubernetes Gateway API, Kubernetes CRD, Kubernetes Ingress, Kubernetes Ingress NGINX, Knative, Docker, Swarm, Nomad, Consul, Consul Catalog, Redis, etcd, ZooKeeper, File, ECS, and HTTP.
Traefik also waits for the certificates that each ACME certificate resolver loads from its storage.

Traefik doesn't wait for the REST provider and the Tailscale certificate resolvers, as they send routing configuration only after an external event.
Traefik doesn't wait for plugin providers either.

As long as a provider can't load its initial routing configuration, `/ready` returns `503`, and the response body lists that provider.
For example, Traefik isn't ready while the Kubernetes API server is unreachable.
When a provider fails to start, for example because of an invalid provider option, Traefik isn't ready until you fix the option and restart Traefik.

### Response Body

`/ready` returns a JSON object, for example:

```text
{"ready":false,"pendingProviders":["kubernetescrd"],"pendingApply":["file"]}
```

| Field | Description |
|:------|:------------|
| <a id="opt-ready-2" href="#opt-ready-2" title="#opt-ready-2">`ready`</a> | `true` once Traefik is ready, `false` otherwise. |
| <a id="opt-terminating" href="#opt-terminating" title="#opt-terminating">`terminating`</a> | `true` during a graceful shutdown. Absent otherwise. |
| <a id="opt-pendingProviders" href="#opt-pendingProviders" title="#opt-pendingProviders">`pendingProviders`</a> | Names of the providers that haven't sent their initial routing configuration yet, for example `kubernetescrd`. Absent when every provider has sent it. |
| <a id="opt-pendingApply" href="#opt-pendingApply" title="#opt-pendingApply">`pendingApply`</a> | Names of the providers whose initial routing configuration Traefik hasn't applied yet. Absent when Traefik has applied every initial routing configuration. |
