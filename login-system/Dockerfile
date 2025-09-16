# Base image
FROM node:20-alpine

# Install dependencies required for development
RUN apk add --no-cache python3 make g++ 

# Set working directory
WORKDIR /app

# Install dependencies first (for better caching)
COPY package*.json ./
COPY prisma ./prisma/
RUN npm install
RUN npx prisma generate

# Copy the rest of the application code
COPY . .

# Build the Next.js application
RUN npm run build

# Expose port (we'll use 4000 as specified in requirements)
EXPOSE 4000

# Use development mode for hot-reload
ENV NODE_ENV=development
ENV PORT=4000

# Start the application in development mode
CMD ["npm", "run", "dev"]