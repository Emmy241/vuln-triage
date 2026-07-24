# Multi-stage build: compile TypeScript in a build stage, ship only the
# compiled output and production dependencies in a slim runtime image.

# ---- build stage ----
FROM node:20-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# ---- runtime stage ----
FROM node:20-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist

# Run as the built-in non-root user (least privilege — do not run as root).
USER node

EXPOSE 3000
CMD ["node", "dist/server.js"]
