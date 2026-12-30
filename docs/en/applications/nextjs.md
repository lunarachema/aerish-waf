# Next.js behind Aerish WAF

[Bahasa Indonesia](../../aplikasi/nextjs.md) · [Other applications](../features.md#guides-for-applications)

For Next.js that you run yourself with `next start` or `output: 'standalone'`. Aerish WAF is already [installed](../../../deployment/server/README.en.md) on the same server.

## 1. Run the application in the network of the WAF

`compose.yaml`, with a `Dockerfile` of your own ([example of Next.js](https://github.com/vercel/next.js/tree/canary/examples/with-docker)):

```yaml
services:
  web:
    build: .
    restart: unless-stopped
    environment:
      HOSTNAME: 0.0.0.0                # without it the WAF may not reach the standalone server
      PORT: "3000"
      AUTH_TRUST_HOST: "true"          # only with Auth.js (NextAuth 5)
      AUTH_SECRET: ${AUTH_SECRET:?set AUTH_SECRET in .env}
    networks: [default, aerish_edge]   # no "ports": visitors can only come through the WAF

networks:
  aerish_edge:
    external: true                     # the network of Aerish WAF
```

```bash
echo "AUTH_SECRET=$(openssl rand -base64 33)" >> .env
docker compose up -d --build
docker compose ps
```

You should see `web` with the state `Up`. No Auth.js? Remove the two lines with `AUTH_`, and skip the first command.
Write `.env` into the file `.dockerignore`. Otherwise the secrets are stored inside the image.
Several applications on this server? Give each service another name and do not call them all `web`: in the network of the WAF that name is the address.

## 2. Add the site

1. In `deployment/server/.env` of the WAF set `APP_CONTAINERS=web` (several names with commas), then run `./aerish start` in that folder.
2. In the Console: **Sites**, **Add a site**. Domain `www.example.com`, server `http`, `web`, port `3000`, application **Next.js**, **Watch first**.
3. Point the DNS of the domain to this server and install a certificate: `./aerish enable https email@example.com`, then under **HTTPS and certificate** choose **Automatic certificate**. When the certificate is there, switch on
   **Move visitors to HTTPS**. [More about it](../../../deployment/server/README.en.md#https)
4. Use it for some days, look at **Events**, then change to **Block**.

The preset for Next.js sets one thing, once, when the site is created: it records more than 20 sign-in attempts per minute from one address at `/api/auth/callback/credentials`.

## 3. Settings behind a proxy

| What you use | What to set |
| --- | --- |
| Server Actions | Nothing. The WAF sends the name of the site in `X-Forwarded-Host`, and that is what Next.js compares ([documentation](https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions)) |
| Auth.js (NextAuth 5) | `AUTH_TRUST_HOST=true` ([documentation](https://authjs.dev/getting-started/deployment)) |
| NextAuth 4 | `NEXTAUTH_URL=https://www.example.com` ([documentation](https://next-auth.js.org/configuration/options)) |
| Streaming and Suspense | Nothing, unless **Look for personal data** is on and set to block or mask: then an answer is held back until it was checked |
| The address of the visitor in your code | `X-Forwarded-For` or `X-Real-IP`. The WAF writes them, a visitor cannot forge them |

Several servers for one site: use the same build on all of them, or the same `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` when you build
([documentation](https://nextjs.org/docs/app/guides/self-hosting#multi-server-deployments)).

**Answers from memory for `/_next/static/`** help most here: the names of the files change with every build, and Next.js itself marks them as `public`. How: [features](../features.md#answers-from-memory).
Do not add `/` or `/_next/data/`.

## 4. Size of uploads

The smallest limit wins: Server Actions 1 MB (`experimental.serverActions.bodySizeLimit`), the WAF 50 MB (**Limits and bots**, **Largest upload (MB)**).
An application with `proxy.ts` (`middleware.ts` before) gets only the first 10 MB; the rest is cut off without an error ([`experimental.proxyClientMaxBodySize`](https://nextjs.org/docs/app/api-reference/config/next-config-js/proxyClientMaxBodySize)).

## 5. What is still refused

Checked on 30 December 2026 with 44 honest requests modelled on the App Router, the Pages Router, Server Actions, NextAuth, tRPC and pictures: **none is refused** at the level Standard, so this preset
has no exceptions. Not yet tried with a running application.

At the level **Strict** 4 of 44 are refused: a parameter that comes twice (`?color=blue&color=white`), links of advertisements with a `%` in them, and `/_next/image` for pictures from a cloud storage.
Use Standard, or make an exception from the event: [false positives](../false-positives.md).

## 6. When something goes wrong

| What you see | Cause |
| --- | --- |
| 502 | `HOSTNAME` is not `0.0.0.0`, or the port is another one |
| *Invalid Server Actions request* | Another proxy between the WAF and the application changes `X-Forwarded-Host` |
| *UntrustedHost* from Auth.js | `AUTH_TRUST_HOST` is not set |
| *Failed to find Server Action* after a new version | An old page is still open in the browser, or the servers use different builds |
| 403 with an event number | Search for that number under **Events** |

Next: [what you can switch on](../features.md).
