FROM node:20-bookworm-slim

# better-sqlite3 jaise native modules build karne ke liye zaroori tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 make g++ \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Pehle sirf package.json copy karo, taaki code badlne par dependencies dobara rebuild na hon
COPY package*.json ./
RUN npm install --omit=dev

# Ab baaki saara code copy karo
COPY . .

EXPOSE 8000

CMD ["node", "server.js"]
