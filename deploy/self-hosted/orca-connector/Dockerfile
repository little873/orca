FROM node:24-alpine

ENV NODE_ENV=production
ENV PORT=8082
ENV ORCA_CONNECTOR_DATA_DIR=/data/connector

WORKDIR /app

COPY package.json ./
RUN mkdir -p /data/connector \
  && chown -R node:node /app /data/connector

COPY --chown=node:node src ./src

USER node
EXPOSE 8082

CMD ["node", "src/index.mjs"]
