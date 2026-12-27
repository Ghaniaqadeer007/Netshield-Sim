# NetShield Sim

A web app for learning computer networks. You can build a network, send packets through it, cut cables, and see how a firewall stops an attack.

It is only a simulation. No real network is touched.

## What you need

- [Python](https://www.python.org/downloads) (tick "Add Python to PATH" when installing)
- [Git](https://git-scm.com/downloads)

## How to run it (Windows)

Open Command Prompt and run these one by one:

```bash
cd %USERPROFILE%\Desktop
git clone https://github.com/Ghaniaqadeer007/Netshield-Sim.git
cd Netshield-Sim
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open **http://localhost:5000** in your browser. Keep Command Prompt open while you use the app. Press `Ctrl+C` to stop it.

On Mac or Linux, use `python3` instead of `python`, `cd ~/Desktop` for the first line, and `source venv/bin/activate` to activate.

### Next time

```bash
cd %USERPROFILE%\Desktop\Netshield-Sim
git pull
venv\Scripts\activate
python app.py
```

## How to use it

1. Click **Load Example** to open a ready-made network.
2. **Send a packet:** in the **Routing** tab, choose PC-1 and Server-1, then click **Send Packet**. It takes the cheapest path (cost 7).
3. **Cut a cable:** click the cable between R1 and R2, then click **Cut Cable**. Send the packet again and it takes another path (cost 10).
4. **Start an attack:** in the **Security** tab, choose PC-3 and Server-1, then click **Start Attack**. The firewall blocks PC-3 after about 2 seconds.

You can also build your own network with the tools on the left, and keep it with **Save** or **Export**.

## Features

- Build networks with PCs, routers and servers
- Find the cheapest path with Dijkstra's algorithm
- Reroute packets when a cable is cut or a device is switched off
- Simulate a flood (DoS) attack and a port scan
- Detect attacks and block them with a firewall
- Save networks and logs as JSON files (no database needed)

## Built with

- **Frontend:** HTML, CSS, JavaScript
- **Backend:** Python, Flask
- **Routing:** NetworkX
- **Storage:** JSON files

## Main files

| File or folder | What it does |
|---|---|
| `app.py` | Starts the app |
| `backend/` | API, routing, attack detection and storage |
| `js/`, `css/`, `index.html` | The web page |
| `data/` | Example network and saved data |
| `tests/` | Automatic tests |

To run the tests:

```bash
python -m unittest discover -s tests
```

## Team

Ayan Waraich, Ghania Qadeer, Iman Ali, Sameer Mahmood

Department of Applied Computing, UET Lahore
