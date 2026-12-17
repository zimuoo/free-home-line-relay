# Root-level Dockerfile so Render works with the default repository root.
# The relay entry service itself lives in relay-entry/.
FROM node:22-alpine
WORKDIR /app
COPY relay-entry/package*.json ./
RUN npm install --omit=dev && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
COPY relay-entry/index.js ./
EXPOSE 3000
CMD ["node", "index.js"]
