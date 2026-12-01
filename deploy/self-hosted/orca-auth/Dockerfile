FROM node:24-alpine

ENV NODE_ENV=production
ENV PORT=8081
ENV ORCA_AUTH_DATA_DIR=/data/auth

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
  && mkdir -p /data/auth \
  && chown -R node:node /app /data/auth

COPY --chown=node:node src ./src

USER node
EXPOSE 8081

CMD ["node", "src/index.mjs"]
