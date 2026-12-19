# Running Exposure — Stage 4

Build the container image and start the HTTP service with no manual setup:

```sh
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Verify readiness and open the operations dashboard:

```sh
curl -sf http://localhost:8080/health
```

The operations dashboard is served at `http://localhost:8080/dashboard` with zero external host dependencies. The service listens on `0.0.0.0:$PORT`, makes zero outbound network calls at runtime, and persists state durably under `DATA_DIR` (`/data` by default) across container restarts including `SIGKILL`.
