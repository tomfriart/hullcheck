<p align="center"><img src="web/static/icon.svg" alt="" width="96" height="96"></p>

<h1 align="center">hullcheck</h1>

<p align="center">
Checks the image of every container on your Docker server for known
vulnerabilities, and tells you which containers to deal with first.
</p>

<p align="center">
<a href="https://github.com/tomfriart/hullcheck/actions/workflows/tests.yml"><img src="https://github.com/tomfriart/hullcheck/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
</p>

![The overview: every container with its findings, what to do about it, and how its test copy behaved](docs/overview.png)

[What it does](#what-it-does) | [Pictures](#pictures) | [Install](#install) | [The sealed test run](#the-sealed-test-run) | [Safety](#keep-it-on-your-own-network) | [Settings](#settings)

hullcheck sees the containers on the server it runs on. It reads the image of
each one, compares what is inside with a list of known vulnerabilities, starts a
**sealed** copy of the image to see how it behaves, and removes that copy again.
When a container moves to a new image, it is scanned by itself.

It never updates, stops or changes your own containers. It tells; you decide.

## What it does

- **Says what to do, not only what is wrong.** Every container gets one answer:
  *Update* (a newer image exists, and how many findings it fixes), *Replace*
  (nobody refreshes this version any more), *Rebuild* (you built the image
  yourself), *Protect* (attacks are likely and there is no newer image yet), *Keep
  an eye on it* or *Wait*.
- **Sorts findings by what you can do about them.** Most vulnerabilities in an
  image never get a fix. Those are folded away as long as there is no sign of
  attacks, and move up by themselves when a fix comes out or attacks become likely.
- **Keeps *urgent* for what is urgent**: a vulnerability that is used in attacks or
  likely to be, an update that fixes a critical or high one, or an old or
  home-made image with a critical one that has a fix. The rest can wait.
- **Shows the chance of attack** of every finding, as estimated by
  [EPSS](https://www.first.org/epss/) for the next 30 days.
- **Sets false alarms apart**, when a list says a package is vulnerable although the
  installed version is newer than the one that fixed it.
- **Suggests a smaller edition** of an image, such as `redis:alpine`, when that has
  at most half of the findings.
- **Scans a newer image before you update.** It is unpacked in a folder you
  choose, compared, and deleted.
- **Notices new images.** A container that moves to a new image is scanned within
  seconds, and its page shows what that fixed and what is new. A container
  with a new name shows up after two minutes, so throwaway containers stay out of
  the list.
- **Checks again every day**, because new vulnerabilities turn up in old images.
- **Watches your disks.** Scans wait when a disk would drop below the free space
  you want to keep.
- **Sends Discord messages**, if you want: urgent ones at once, the rest as one
  summary a day, and only about what you can do something about.
- **Works on a phone.** Every feature is there on a small screen too.

## Pictures

All containers and numbers in these pictures are invented.

**One container**: what to do, what a new image changed, the findings sorted by what
you can do about them, the chance of attack, and whether the vulnerable part was seen in use. (Colour mode: Dark)

![A container page with its findings and the result of the sealed test run](docs/container.png)

**Settings** (colour mode: Darker)

![The settings page](docs/settings.png)

**On a phone**, in the three colour modes: Mixed, Dark and Darker.

<p align="center">
<img src="docs/phone-overview.png" alt="Overview on a phone" width="250">
<img src="docs/phone-container.png" alt="A container on a phone" width="250">
<img src="docs/phone-settings.png" alt="Settings on a phone" width="250">
</p>

## The sealed test run

Reading an image shows what is in it. Starting it shows how it behaves: as which
user it runs, which ports it opens, and which of the vulnerable parts are really
in use. The copy gets:

- no network, not even to your other containers;
- none of your folders, passwords, variables or settings;
- no extra rights, and a limit on memory, processor time and what it may write;
- a time limit (60 seconds, you can change it), after which it is removed.

Many programs stop at once without their settings. That is fine: the scan itself
does not need the test run. That is also why a part that was not seen is called
"not seen in use", never "not in use", and "use not known" when the copy stopped
too soon to tell. You can switch the test run off, for
everything or for some containers.

You can look at it first, with invented containers and without access to Docker:

```sh
docker run --rm -p 8087:8087 ghcr.io/tomfriart/hullcheck demo
```

## Install

You need Docker with Compose, on x86-64 or ARM64. The image is
`ghcr.io/tomfriart/hullcheck`.

```sh
mkdir hullcheck && cd hullcheck
mkdir data && sudo chown 99:100 data
curl -fsSLo docker-compose.yml https://raw.githubusercontent.com/tomfriart/hullcheck/main/docker-compose.example.yml
```

Look at three things in `docker-compose.yml`:

- **`group_add`**: the group that owns the Docker socket. Find its number with
  `stat -c %g /var/run/docker.sock`. On Unraid it is 281.
- **`./data`**: the folder for settings and results. It must belong to user 99.
- **`TZ`**: your time zone, for the daily check and the summary.

```sh
docker compose up -d
```

Open `http://<your server>:8087` and choose a work folder, on a disk with at least
20 GB free. hullcheck downloads the vulnerability list (about 240 MB) and starts the
first scan. After that it goes on by itself.

<details>
<summary>Without Compose, for example on Unraid</summary>

```sh
mkdir -p /mnt/user/appdata/hullcheck && chown 99:100 /mnt/user/appdata/hullcheck
docker run -d --name hullcheck --restart unless-stopped -p 8087:8087 \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  --security-opt no-new-privileges --cap-drop ALL \
  -e TZ=Etc/UTC \
  -v /mnt/user/appdata/hullcheck:/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/tomfriart/hullcheck:latest
```

</details>

**Update** with `docker compose pull && docker compose up -d`. Settings and results stay.

**Remove** with `docker compose down`, and delete the data folder and the work
folder. hullcheck leaves nothing else behind.

To open the page by a name instead of an address, add the name to
`ALLOWED_HOSTS`.

## Where it stores things

| What | Where | How much |
|---|---|---|
| Settings, results, history | the data folder | about 10 MB for 50 containers |
| The vulnerability list, and images while they are unpacked | the work folder you choose on the page | about 4 GB, and 5 GB more for a moment while the list is replaced |
| What a test copy writes | Docker's own storage, until the copy is removed | at most 1 GB, you can change it |

The images you already have are read where they are, so they take no extra room.
hullcheck deletes only files in its own work folder.

## Keep it on your own network

**Access to the Docker socket is full control of the server.** hullcheck needs it
to read images and to start its helpers. So do not put this page on the
internet, and set a password under Settings if others share your network.

What it does to limit the risk:

- The page itself runs without any rights, as an ordinary user.
- Images are read by short-lived helper containers without network, that can read
  but not write.
- Every container it starts carries its own mark, and the code refuses to stop or
  remove one without it.
- It never asks Docker for the variables or passwords of your containers.
- Requests from other websites and unknown host names are refused.

What leaves your server: questions to the registries of your images ("is there
a newer one?", "is there a smaller edition?"), the download of the vulnerability list, and Discord messages if
you set them up. There is no tracking.

## What it cannot do

- It finds *known* vulnerabilities in packages the scanners recognise. A program
  that was compiled into an image by hand can be missed.
- A finding says that a vulnerable version is present, not that it can be abused
  in your setup.
- The chance of attack is an estimate for all servers in the world together. It
  does not know yours. A finding without a sign of attacks is not proven safe.
- If a scanner skips the packages of an image, hullcheck says the image could not
  be read fully. It does not call it fine.

## Settings

Everything is on the Settings page: when to check, how many scans at once, the test
run, smaller editions, the lowest severity to show, how long accepted findings stay hidden, which
containers can be reached from the internet, Discord, and a password.

A few things are set in `docker-compose.yml`:

| Variable | Default | |
|---|---|---|
| `TZ` | `Etc/UTC` | time zone |
| `ALLOWED_HOSTS` | | names the page may be opened by, besides IP addresses; separate them with commas |
| `LISTEN` | `:8087` | address and port inside the container |
| `HULLCHECK_IMAGE` | found by itself | the image the helpers are started from |

## Develop

```sh
./go.sh test ./...    # Go runs in a container
./build.sh            # tests the pages in a real browser, then builds hullcheck:local
docker run --rm -p 8087:8087 hullcheck:local demo
```

`test/browser.sh` opens every page at six screen widths and in three colour modes, uses every
feature by touch and by mouse, and walks through the pages by keyboard. It fails
when a phone lacks something a desktop has.

## Thanks to

[Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype)
by Anchore do the reading and matching (Apache 2.0). The typeface is
[Figtree](https://github.com/erikdkennedy/figtree) (SIL Open Font License).

## License

MIT
