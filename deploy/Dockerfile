FROM node:22-slim AS console
WORKDIR /src
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

FROM python:3.13-slim
WORKDIR /app
COPY backend/pyproject.toml backend/constraints.txt ./
COPY backend/aigs ./aigs
RUN pip install --no-cache-dir -c constraints.txt .
COPY --from=console /src/dist /app/console
RUN useradd --system --uid 10001 aigs && mkdir /data && chown aigs /data
USER aigs
ENV AIGS_DATA_DIR=/data AIGS_CONSOLE_DIR=/app/console PYTHONUNBUFFERED=1
VOLUME /data
