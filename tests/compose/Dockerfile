FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server sudo \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash tester \
    && useradd -m bifrost \
    && useradd -m agent \
    && echo tester:test-password | chpasswd \
    && printf '%s\n' 'Defaults:tester timestamp_type=global' 'tester ALL=(root) /usr/bin/id' > /etc/sudoers.d/tester \
    && chmod 0440 /etc/sudoers.d/tester \
    && mkdir -p /run/sshd \
    && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bifrost_mcp ./bifrost_mcp
