# wyrelog

wyrelog is a C17 access-control and Datalog fact-store service built on
GLib, SQLite and DuckDB. It ships the `wyrelogd` daemon and the `wyctl`
command-line tool.

## Documentation

The latest documentation is published at
**https://semantic-reasoning.github.io/wyrelog/**. Start there for
installation, operation and design notes; it is kept current with `main`.

## Quick start

```sh
git clone https://github.com/semantic-reasoning/wyrelog.git
cd wyrelog
meson setup builddir
meson compile -C builddir
meson test -C builddir
```

Requirements, build options and platform notes are covered in the
[Installation Guide](https://semantic-reasoning.github.io/wyrelog/installation/).

## License

wyrelog is available under GPL-3.0-or-later, with a commercial license
available. See [LICENSE.md](LICENSE.md) for details.
