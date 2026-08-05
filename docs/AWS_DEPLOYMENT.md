# AWS Deployment Guide

Deploys the Cloud-Based Vulnerability Assessment Lab on an AWS Free Tier
EC2 instance, with either a bare-metal (systemd + Nginx) or Docker-based
setup.

---

## 1. AWS Account & VPC Setup

1. Sign in to the AWS Console → **VPC** → confirm/create a VPC
   (`10.0.0.0/16`) with a public subnet (`10.0.1.0/24`) and an attached
   Internet Gateway.
2. If deploying a second instance as your **authorized scan target**
   (recommended over scanning third parties), place it in the same VPC
   — either the same public subnet or a private subnet reachable from the
   app instance's security group.

## 2. Security Groups

Create a security group for the application instance:

| Type | Protocol | Port | Source |
|---|---|---|---|
| SSH | TCP | 22 | **Your IP only** (`x.x.x.x/32`) |
| HTTP | TCP | 80 | `0.0.0.0/0` |
| HTTPS | TCP | 443 | `0.0.0.0/0` |

Create a **separate** security group for the scan-target instance (if
using one) that allows inbound traffic **only from the app instance's
security group**, not from the internet.

## 3. Launch the EC2 Instance

- AMI: **Ubuntu Server 22.04 LTS** (or 24.04 LTS)
- Instance type: **t2.micro** (AWS Free Tier eligible)
- Storage: 8–20 GB gp3 (Free Tier allows up to 30 GB)
- Key pair: create/download a `.pem` key for SSH access
- Attach the security group created in step 2

## 4. Connect via SSH

```bash
chmod 400 your-key.pem
ssh -i your-key.pem ubuntu@<EC2_PUBLIC_IP>
```

## 5. Bootstrap the instance

Copy `scripts/setup_ec2.sh` to the instance (via `scp` or `git clone` the
repo directly on the instance) and run it:

```bash
scp -i your-key.pem scripts/setup_ec2.sh ubuntu@<EC2_PUBLIC_IP>:~
ssh -i your-key.pem ubuntu@<EC2_PUBLIC_IP>
sudo bash setup_ec2.sh
```

This installs Python 3.12, Nmap, Nginx, Certbot, creates the non-root
`vulnlab` system user, and grants Nmap raw-socket capability without
running the app as root.

## 6. Deploy the application code

```bash
sudo -u vulnlab git clone <your-repo-url> /opt/vuln-lab
cd /opt/vuln-lab
sudo -u vulnlab python3.12 -m venv venv
sudo -u vulnlab ./venv/bin/pip install -r requirements.txt
sudo -u vulnlab cp .env.example .env
sudo -u vulnlab nano .env   # set SECRET_KEY, DATABASE_URL if using RDS, etc.
```

Add your authorized scan target(s) to `scripts/authorized_targets.txt`.

## 7. Configure Gunicorn via systemd

```bash
sudo cp systemd/vuln-lab.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vuln-lab
sudo systemctl status vuln-lab
```

## 8. Configure Nginx reverse proxy

```bash
sudo cp docker/nginx/vuln-lab.conf /etc/nginx/sites-available/vuln-lab.conf
```

Edit the copied file: change `proxy_pass http://web:8000;` to
`proxy_pass http://127.0.0.1:8000;` (no Docker network here), and set
`server_name yourdomain.com;`.

```bash
sudo ln -s /etc/nginx/sites-available/vuln-lab.conf /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl reload nginx
```

## 9. Enable HTTPS with Let's Encrypt

Point your domain's DNS A record at the EC2 instance's public IP first,
then:

```bash
sudo certbot --nginx -d yourdomain.com
```

Certbot will automatically edit the Nginx config to redirect HTTP → HTTPS
and set up auto-renewal via a systemd timer.

## 10. Verify

Visit `https://yourdomain.com`, register an account, and run a scan
against an authorized target.

```bash
sudo systemctl status vuln-lab
sudo journalctl -u vuln-lab -f     # tail application logs
sudo tail -f /var/log/nginx/access.log
```

---

## Alternative: Docker Compose Deployment on EC2

If you prefer containers, skip steps 6–8 above and instead:

```bash
sudo apt install -y docker.io docker-compose-plugin
sudo usermod -aG docker ubuntu
# log out and back in for group change to apply
cd /opt/vuln-lab/docker
cp ../.env.example ../.env   # edit values
docker compose up -d --build
```

Then still complete step 9 (Certbot) by installing Certbot on the host and
using its standalone/webroot mode, or by fronting the Nginx container with
a host-level Nginx doing TLS termination — documented trade-off: the
bundled `nginx` container config in `docker/nginx/vuln-lab.conf` is HTTP
(:80) only, intended for the app-container proxy hop, not public TLS
termination on its own in this topology.

---

## Cost Notes (AWS Free Tier)

- `t2.micro` — 750 hours/month free for 12 months
- 30 GB gp3/gp2 EBS storage — free tier eligible
- Data transfer — 100 GB/month outbound free (first 12 months, then
  standard AWS pricing/rules apply — verify current Free Tier terms on
  the AWS website, as these details can change)
