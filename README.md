# TuxTrip

TuxTrip deployment repository with the [Flask backend](backend/) and
[Vue frontend](frontend/) as SSH Git submodules.

```sh
git clone --recurse-submodules git@github.com:MrMEEE/TuxTrip.git
```

See [OKD deployment instructions](deploy/openshift/README.md) for UBI 10 S2I
builds, persistent data, self-hosted Denmark map services and the HTTPS Route.
