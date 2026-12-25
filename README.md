# Infrastructure server

The API for [infrastructure-client](https://github.com/0xzahed/infrastructure-client), a civic issue reporting system for citizens, staff and admins.

## Getting started

```bash
git clone https://github.com/0xzahed/infrastructure-server.git
cd infrastructure-server
npm install
npm start
```

## Settings

Create a `.env` file:

| Variable | Purpose |
|---|---|
| `DB_USER` | MongoDB user |
| `DB_PASS` | MongoDB password |
| `DB_CLUSTER` | MongoDB cluster address |
| `DB_NAME` | Database name |
| `FB_SERVICE_KEY` | Firebase service key |
| `STRIPE_SECRET_KEY` | Stripe secret key |
| `PORT` | Server port |

## Routes

| Method | Route | Purpose |
|---|---|---|
| POST, GET, PATCH | `/users` | Create, read and update users |
| GET, POST, PATCH, DELETE | `/issues` | Report and manage issues |
| POST, DELETE | `/issues/:id/upvote` | Add or remove an upvote |
| GET, POST | `/issues/:id/comments` | Issue comments |
| GET, PATCH | `/staff/...` | Assigned issues, stats and staff profile |
| GET, POST, PUT, PATCH, DELETE | `/admin/...` | Users, staff and issue assignment |

## Built with

Node.js, Express 5, MongoDB, Firebase Admin and Stripe.
