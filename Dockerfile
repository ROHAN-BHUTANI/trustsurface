FROM node:22-slim AS web
WORKDIR /w
COPY web/package.json ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
COPY --from=web /w/dist ./web/dist
EXPOSE 8000
CMD ["sh", "-c", "python lab/build_world.py && (python -m lab.server &) && uvicorn trustsurface.api:app --host 0.0.0.0 --port 8000"]
