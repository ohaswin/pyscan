# Scan files from a Docker image

The Docker command creates a stopped container from an image, copies a path to the host, then runs the directory scanner on the copy. It needs a working Docker CLI and daemon. It does not build a Dockerfile or run pip in the container.

!!! danger "Use a fresh working directory"
    Pyscan creates `./tmp/docker-files` and recursively deletes it after a successful scan. Existing files there can be lost. Findings and errors can leave a container and copied files behind. Never share this directory between concurrent scans.

For an image with a project under `/app`, use a disposable working directory and copy the directory contents.

```bash
work=$(mktemp -d)
(cd "$work" && pyscan docker --name my-app:local --path app/.)
```

Pyscan prefixes the path with `/`. A nested directory created by the copy can hide a manifest from the nonrecursive scanner. Verify the [input priority](dependency-sources.md) and use pinned versions because fallback resolution runs on the host.

If interrupted, inspect `docker ps -a` and the working directory. Identify the container and files from this run before removing anything. See the [Docker implementation](../internals/docker/index.md).
