VERSION = $(shell git describe --tags --always --dirty)
INTERACTIVE ?= i


build: pre
	cargo build --examples

format:
	cargo fmt --all

pre:
	cargo fmt --all -- --check
	cargo deny check licenses
	cargo clippy --all-targets
	cargo clippy --all-targets --no-default-features
	cargo clippy --all-targets --all-features

xfstests:
	docker build -t fuser:xfstests -f xfstests.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	# LINUX_IMMUTABLE is for chattr +i/+a, and SYS_PACCT for BSD process accounting. Neither
	# is in Docker's default set, and without them those tests fail rather than skip.
	# The seccomp profile is left on: turning it off would let the io_uring tests run, but it
	# also unblocks swapon, and swap is a global resource rather than a per-container one
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --cap-add IPC_OWNER --cap-add SYS_PACCT \
	 --cap-add LINUX_IMMUTABLE --device /dev/fuse --security-opt apparmor:unconfined \
	 --memory=2g --kernel-memory=200m \
	 -v "$(shell pwd)/logs:/code/logs" fuser:xfstests bash -c "cd /code/fuser && ./xfstests.sh"

# The same suite and the same image, with the filesystem served through the async API. Built
# without the tokio feature, its methods run on the session's thread
xfstests_async:
	docker build -t fuser:xfstests -f xfstests.Dockerfile .
	# The permissions are those of xfstests, for the same reasons
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --cap-add IPC_OWNER --cap-add SYS_PACCT \
	 --cap-add LINUX_IMMUTABLE --device /dev/fuse --security-opt apparmor:unconfined \
	 --memory=2g --kernel-memory=200m -e FUSER_API_OPTIONS=--async \
	 -v "$(shell pwd)/logs:/code/logs" fuser:xfstests bash -c "cd /code/fuser && ./xfstests.sh"

# The same suite through the async API, built with the tokio feature: the methods of the
# filesystem run as tasks of a tokio runtime
xfstests_tokio:
	docker build --build-arg BUILD_FEATURES='--features=tokio' -t fuser:xfstests-tokio -f xfstests.Dockerfile .
	# The permissions are those of xfstests, for the same reasons
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --cap-add IPC_OWNER --cap-add SYS_PACCT \
	 --cap-add LINUX_IMMUTABLE --device /dev/fuse --security-opt apparmor:unconfined \
	 --memory=2g --kernel-memory=200m -e FUSER_API_OPTIONS=--async \
	 -v "$(shell pwd)/logs:/code/logs" fuser:xfstests-tokio bash -c "cd /code/fuser && ./xfstests.sh"

pjdfs_tests: pjdfs_tests_fuse2 pjdfs_tests_fuse3 pjdfs_tests_pure pjdfs_tests_async pjdfs_tests_tokio

pjdfs_tests_fuse2:
	docker build --build-arg BUILD_FEATURES='--features=libfuse2' -t fuser:pjdfs-2 -f pjdfs.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/logs:/code/logs" fuser:pjdfs-2 bash -c "cd /code/fuser && ./pjdfs.sh"

pjdfs_tests_fuse3:
	docker build --build-arg BUILD_FEATURES='--features=libfuse3' -t fuser:pjdfs-3 -f pjdfs.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/logs:/code/logs" fuser:pjdfs-3 bash -c "cd /code/fuser && ./pjdfs.sh"

pjdfs_tests_pure:
	docker build --build-arg BUILD_FEATURES='' -t fuser:pjdfs-pure -f pjdfs.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/logs:/code/logs" fuser:pjdfs-pure bash -c "cd /code/fuser && ./pjdfs.sh"

# The same suite and the same image as pjdfs_tests_pure, with the filesystem served through
# the async API. Built without the tokio feature, its methods run on the session's thread
pjdfs_tests_async:
	docker build --build-arg BUILD_FEATURES='' -t fuser:pjdfs-pure -f pjdfs.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -e FUSER_API_OPTIONS=--async \
	 -v "$(shell pwd)/logs:/code/logs" fuser:pjdfs-pure bash -c "cd /code/fuser && ./pjdfs.sh"

# The same suite through the async API, built with the tokio feature: the methods of the
# filesystem run as tasks of a tokio runtime
pjdfs_tests_tokio:
	docker build --build-arg BUILD_FEATURES='--features=tokio' -t fuser:pjdfs-tokio -f pjdfs.Dockerfile .
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -e FUSER_API_OPTIONS=--async \
	 -v "$(shell pwd)/logs:/code/logs" fuser:pjdfs-tokio bash -c "cd /code/fuser && ./pjdfs.sh"

mount_tests:
	docker build -t fuser:mount_tests_libfuse2 -f mount_tests_libfuse2.Dockerfile .
	docker build -t fuser:mount_tests_libfuse3 -f mount_tests_libfuse3.Dockerfile .
	mkdir -p docker-cargo-caches/target docker-cargo-caches/git docker-cargo-caches/registry
	# Additional permissions are needed to be able to mount FUSE
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/docker-cargo-caches/target:/code/fuser/target" \
	 -v "$(shell pwd)/docker-cargo-caches/git:/root/.cargo/git" \
	 -v "$(shell pwd)/docker-cargo-caches/registry:/root/.cargo/registry" \
	 fuser:mount_tests_libfuse3 bash -c "cd /code/fuser && cargo run -p fuser-tests -- simple"
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/docker-cargo-caches/target:/code/fuser/target" \
	 -v "$(shell pwd)/docker-cargo-caches/git:/root/.cargo/git" \
	 -v "$(shell pwd)/docker-cargo-caches/registry:/root/.cargo/registry" \
	 fuser:mount_tests_libfuse2 bash -c "cd /code/fuser && cargo run -p fuser-tests -- linux-mount-libfuse2"
	docker run --rm -$(INTERACTIVE)t --cap-add SYS_ADMIN --device /dev/fuse --security-opt apparmor:unconfined \
	 -v "$(shell pwd)/docker-cargo-caches/target:/code/fuser/target" \
	 -v "$(shell pwd)/docker-cargo-caches/git:/root/.cargo/git" \
	 -v "$(shell pwd)/docker-cargo-caches/registry:/root/.cargo/registry" \
	 fuser:mount_tests_libfuse3 bash -c "cd /code/fuser && cargo run -p fuser-tests -- linux-mount-libfuse3"

test_passthrough:
	cargo build --example passthrough --example passthrough_fork
	sudo tests/test_passthrough.sh target/debug/examples/passthrough
	sudo tests/test_passthrough.sh target/debug/examples/passthrough_fork

test: pre mount_tests pjdfs_tests xfstests xfstests_async xfstests_tokio
	cargo test

test_macos: pre
	cargo doc --all --no-deps
	./tests/macos_enable_fskit.sh
	cargo test --all --all-targets
	cargo run -p fuser-tests -- macos-mount
	./tests/macos_pjdfs.sh
