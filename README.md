# Project T

A Bolt-based Node.js/TypeScript project.

## Prerequisites

- [Node.js](https://nodejs.org/) (v16 or higher recommended)
- [npm](https://www.npmjs.com/) or [yarn](https://yarnpkg.com/)
- [Composer](https://getcomposer.org/) (PHP dependency manager)
- [cacert.pem](https://curl.se/docs/caextract.html) (for curl/PHP SSL support)
- [w64devkit 2.3.0](https://github.com/skeeto/w64devkit/releases) (Windows development toolkit)
- [curl](https://curl.se/download.html) (command-line tool for transferring data)
- [PHP CLI](https://windows.php.net/download/) (PHP command-line interface)
- [npcap-sdk-1.15](https://npcap.com/#download) and npcap runtime (for network capture)
- [msys64](https://www.msys2.org/) (minimal system for Windows)

## Setup

1. **Install dependencies:**
   ```bash
   npm install
   # or
   yarn install
   ```

2. **Environment variables:**
   - Copy `.env.example` to `.env` and update values as needed (if applicable).

3. **Run the project:**
   ```bash
   npm start
   # or
   yarn start
   ```

## Development

- To run in development mode (with hot reload, if configured):
  ```bash
  npm run dev
  # or
  yarn dev
  ```

## Common Dependencies

- `@slack/bolt` (if using Slack Bolt framework)
- `typescript` (if using TypeScript)
- `dotenv` (for environment variables)
- Other dependencies as listed in `package.json`

## Additional Notes

- Ensure `cacert.pem` is properly referenced by your PHP and curl installations for SSL support.
- Add Composer's global `vendor/bin` directory to your PATH if you use global Composer packages.
- Install npcap runtime after the SDK for proper network capture functionality.
- Use w64devkit and msys64 for building or compiling native modules if required.

## Scripts

Check `package.json` for available scripts.

---

**Feel free to update this README with more specific instructions as your project evolves.**
