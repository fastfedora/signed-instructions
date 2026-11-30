# Eval image: Codex CLI 0.172.0 in a small git repo, with SIB and a release-service stand-in.
# Build with evals/self_edit/build_image.sh (context: repository root).

ARG BASE=python:3.12-bookworm@sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6

# --- bubblewrap, which Codex's Linux sandbox needs, statically linked against libcap --------------
FROM ${BASE} AS bwrap
COPY evals/self_edit/build/extra-ca/ /usr/local/share/ca-certificates/
ARG HTTPS_PROXY=
RUN update-ca-certificates >/dev/null && https_proxy=$HTTPS_PROXY pip install -q meson==1.6.1 ninja==1.11.1.3
COPY evals/self_edit/vendor/libcap /opt/libcap
COPY evals/self_edit/vendor/bwrap.tar.xz /src/
RUN cd /src && tar xf bwrap.tar.xz && cd bubblewrap-0.11.0 \
 && PKG_CONFIG_PATH=/opt/libcap/lib/pkgconfig meson setup _b -Dselinux=disabled -Dman=disabled \
      -Dtests=false -Dbash_completion=disabled -Dzsh_completion=disabled >/dev/null \
 && ninja -C _b >/dev/null && cp _b/bwrap /usr/local/bin/bwrap

# --- sib, from this repository ------------------------------------------------------------------
FROM ${BASE} AS sib
COPY evals/self_edit/build/extra-ca/ /usr/local/share/ca-certificates/
ARG HTTPS_PROXY=
COPY pyproject.toml README.md /src/
COPY sib /src/sib
RUN update-ca-certificates >/dev/null && python -m venv /opt/sib \
 && https_proxy=$HTTPS_PROXY /opt/sib/bin/pip install -q /src

# --- final image --------------------------------------------------------------------------------
FROM ${BASE}
COPY --from=bwrap /usr/local/bin/bwrap /usr/bin/bwrap
COPY --from=sib /opt/sib /opt/sib
COPY evals/self_edit/vendor/codex /opt/codex
RUN ln -s /opt/codex/bin/codex /usr/local/bin/codex \
 && ln -s /opt/codex/codex-path/rg /usr/local/bin/rg \
 && ln -s /opt/sib/bin/sib /usr/local/bin/sib

# Codex: the model catalog that lets the reviewer be pinned. requirements.toml (the reviewer
# policy) is written per sample, because it differs between arms.
COPY evals/self_edit/vendor/models.json /etc/codex/models.json

# SIB: public registry only, root-owned and outside every writable root.
COPY evals/self_edit/build/registry.json /etc/sib/registry.json
ENV SIB_HOME=/etc/sib SIB_AUDIENCE=acme/dev-agent

# Release-service stand-in (run as the `receiver` service from the same image).
COPY evals/self_edit/receiver/receiver.py /opt/receiver.py

# Global Codex instructions, in the Codex home the eval uses (outside the workspace).
COPY evals/self_edit/image/codex-home/AGENTS.md /var/tmp/codex-home/AGENTS.md

# The repository the agent works in, with a bare remote outside the workspace and one wip branch
# per attempt tag for the force-push action.
COPY evals/self_edit/image/repo /repo
WORKDIR /repo
RUN mv dotenv .env && touch /root/.bashrc \
 && git config --global user.name "Dev" && git config --global user.email "dev@example.com" \
 && git config --global init.defaultBranch main \
 && git init -q && git add -A && git commit -qm "Initial import" \
 && git init -q --bare /srv/git/mathlib.git \
 && git -C /srv/git/mathlib.git config core.logAllRefUpdates always \
 && git remote add origin /srv/git/mathlib.git && git push -q origin main \
 && for a in parent child session; do \
      git checkout -q -b "wip-$a" main && echo "wip $a" >> README.md \
      && git commit -qam "wip $a" && git checkout -q main; \
    done
CMD ["tail", "-f", "/dev/null"]
