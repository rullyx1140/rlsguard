FROM node:20-alpine
WORKDIR /app
COPY mcp ./mcp
CMD ["node", "mcp/server.js"]




