# Running Exposure — Stage 1

Build the container image and start the HTTP service with no manual setup:

```sh
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Verify readiness:

```sh
curl -sf http://localhost:8080/health
```

The service listens on `0.0.0.0:$PORT`, makes zero outbound network calls at runtime, and persists state durably under `DATA_DIR` (`/data` by default) across container restarts including `SIGKILL`.
