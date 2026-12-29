# Docker adapter

[list_files_in_docker_image](https://github.com/ohaswin/pyscan/blob/master/src/docker/mod.rs) awaits Docker subprocesses in order using Tokio. The host performs file operations and all version lookups.

| Step | Effect |
| --- | --- |
| `docker create IMAGE` | Read the new stopped container ID from stdout |
| `create_dir_all` | Prepare `./tmp/docker-files` under the working directory |
| `docker cp ID:/PATH ./tmp/docker-files` | Copy the supplied path from the container |
| `scan_dir` | Run ordinary discovery at the copy destination |
| `remove_dir_all` | Recursively remove the destination |
| `docker stop` and `docker rm` | Attempt to stop and remove the container |

Create and copy check subprocess exit status. Stop and removal check command execution errors but ignore unsuccessful exit statuses. Paths must convert to Unicode for the copy command.

Cleanup follows the scan on the success path. A propagated failure or a direct exit on findings can skip it. There is no unique per-run directory or cleanup guard. See [safe working-directory practices](../../usage/docker.md) before running this command.
