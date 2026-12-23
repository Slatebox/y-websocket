# Pinned to the exact Node the live relay runs (node:20-alpine floats to any newer 20.x on rebuild).
# Keep this in step with the deployed runtime; pin the digest too if the registry tag is ever republished.
FROM node:20.20.2-alpine

RUN mkdir -p /home/node/app/node_modules && chown -R node:node /home/node/app
WORKDIR /home/node/app
COPY --chown=node:node package*.json ./
USER node
# npm ci installs exactly the lockfile, so the image is what was tested (npm install could resolve newer).
RUN npm ci
COPY --chown=node:node . .
EXPOSE 3000
ENV HOST=0.0.0.0
ENV PORT=3000

CMD [ "npm", "start" ]