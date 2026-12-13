FROM node:18-alpine
WORKDIR /app
RUN apk add --no-cache util-linux python3 openssh-client
COPY package*.json ./
RUN npm install
COPY . .
ENV PORT=3003
EXPOSE 3003
CMD ["node", "server.js"]
