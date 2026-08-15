FROM node:20-bookworm-slim
WORKDIR /opt/vps-guard
COPY package.json ./
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables ca-certificates && rm -rf /var/lib/apt/lists/*
RUN npm install --omit=dev --no-audit --no-fund
COPY agent.js ./
COPY kernel-hardening.sh ./
RUN chmod +x kernel-hardening.sh
ENV VPS_GURAD_SERVER=http://host.docker.internal:8787
CMD ["node", "agent.js"]
