# Development

## Setup

First things first, you'll need to fork and clone the repository to your local machine.

`git clone https://github.com/ecosyste-ms/advisories.git`

The project uses ruby on rails which have a number of system dependencies you'll need to install.

- [ruby](https://www.ruby-lang.org/en/documentation/installation/)
- [postgresql 14](https://www.postgresql.org/download/)
- [node.js 16+](https://nodejs.org/en/download/)
- [redis](https://redis.io/download/) (for Sidekiq background jobs)

You will then need to set some configuration environment variables. Copy `env.example` to `.env.development` and customise the values to suit your local setup.

Once you've got all of those installed, from the root directory of the project run the following commands:

```
bin/setup
rails server
```

You can then load up [http://localhost:3000](http://localhost:3000) to access the service.

### Background Jobs

Background tasks are handled by [Sidekiq](https://github.com/mperham/sidekiq), the workers live in [app/workers](app/workers/).

Sidekiq is automatically run by `bin/dev`, but if you need to run it manually, run the following command:

`bundle exec sidekiq`

The Sidekiq web interface is available at [http://localhost:3000/sidekiq](http://localhost:3000/sidekiq).

### Docker

Alternatively you can use the existing docker configuration files to run the app in a container.

Run this command from the root directory of the project to start the service.

`docker-compose up --build`

You can then load up [http://localhost:3000](http://localhost:3000) to access the service.

For access the rails console use the following command:

`docker-compose exec app rails console`

Runing rake tasks in docker follows a similar pattern:

`docker-compose exec app rake advisories:sync`

## Importing data

The default set of supported data sources are listed in [db/seeds.rb](db/seeds.rb) and can be automatically enabled with the following rake command:

`rake db:seed`

You can then start syncing data for each source with the following command, this may take a while:

`rake advisories:sync`

### Distribution advisories

The OSV source imports the advisories that [OSV](https://osv.dev) publishes for Debian trixie and Ubuntu noble, the releases the patch index tracks. Each one names a distribution source package and the version that fixes it, and carries the upstream CVE as an identifier.

`rake advisories:sync_osv`

The first run downloads the full Debian and Ubuntu archives, about 900 MB together. Later runs read OSV's change index and fetch only the records modified since. `Sources::Osv::EXPORTS` lists which releases are kept.

The same source imports OSV's opam advisories, which the OCaml security team publishes. opam versions are compared with Debian ordering, which is the algorithm opam uses, and an advisory takes its repository from the git range OSV records for it.

Julia advisories include upstream CVE identifiers and fixes for binary packages such as `Gettext_jll`. Version lookups distinguish rebuilds such as `0.20.1+0` and `0.20.1+1`.

Hackage advisories use Haskell package versions. A version lookup compares every numeric component, including the fourth component in releases such as `0.2.21.1`.

CRAN advisories keep R package versions as published. Version lookups treat dots and hyphens as numeric component separators, so `0.1-8` and `0.1.8` match the same range.

Alpine package lookups cover source packages in Alpine 3.23. The importer reads that release from Alpine’s OSV export and compares package revisions using apk ordering. Use `ecosystem=alpine` or a PURL such as `pkg:apk/alpine/rsyslog`.

### Conda mappings

After migration, run `bundle exec rake conda_pypi_mappings:sync`. The daily job downloads the [Parselmouth relations](https://github.com/prefix-dev/parselmouth) for conda-forge, Bioconda and PyTorch. It checks the full feed counts and stores one row per Conda release and mapped Python distribution version named in an active advisory. A row lists build names only when its mapping varies between builds. The next sync adds mappings after a package’s first advisory and removes them after its last withdrawal. A failed refresh leaves the previous mappings available.

### CPE mappings

After running the database migration, run `bundle exec rake cpe_mappings:sync` to populate the lookup table. The task downloads the SCANOSS `purl2cpe.db.zip` snapshot and stores the distinct PURLs for each CPE product in PostgreSQL. At lookup time the API checks the requested version against advisory ranges.

The daily job in `app.json` runs the same task. If an import fails and a previous snapshot exists, the task refreshes package links using that snapshot and reports the import error.

The OSV sync keeps the CPE product and repository from each Git range. After importing the SCANOSS snapshot, the daily job checks those pairs against package metadata and refreshes Related packages. You can rerun that step with `bundle exec rake cpe_mappings:link_packages`. A match appears on the package page and in unversioned PURL lookups. Looking up a specific version still requires a package advisory range.

When a package also matches by repository, Related packages shows `cpe` as its classification. If the CPE match goes away, the next refresh restores the repository classification when that link still exists.

Run `bundle exec rake nvd:sync_repository_links` after the SCANOSS import. The daily job reads the NVD yearly feeds for CVE IDs on active advisories and matches vulnerable application CPEs against `config/repology_repositories.json` and the local SCANOSS import. It checks each feed against its published checksum and uses `jq` to read one CVE at a time. The same task downloads [Anchore’s NVD corrections](https://github.com/anchore/nvd-data-overrides). When a correction supplies configurations for a CVE, they replace NVD’s configurations and carry `source: anchore` in the stored evidence. New links replace the previous set after both sources have been read.

To regenerate the JSON file, download a [Repology database dump](https://dumps.repology.org/), install `zstd`, and run `bundle exec rake 'cpe_mappings:generate_repositories[/path/to/repology.sql.zst]'` against a local database with the SCANOSS mappings. Each application CPE in the file maps to one Repology project with an unrestricted CPE entry. Exactly one of the project's upstream repository links also appears in SCANOSS.

### Downstream patches

The daily jobs in `app.json` import the patches that Debian trixie, Ubuntu noble and Homebrew core apply on top of upstream source. Debian and Ubuntu patches come from the quilt series in each source package, including the security and updates pockets. Homebrew patches come from each formula's default `patch` declarations.

```sh
bundle exec rake patches:sync:debian
bundle exec rake patches:sync:homebrew
bundle exec rake patches:sync:ubuntu
```

Each job skips releases it has already seen and attempts up to 200 imports per run, so the first sync of a distribution needs a much larger `PATCH_SYNC_LIMIT`. Set `PATCH_SYNC_PACKAGE` to a source package or formula name to sync one package. A release that fails to parse is recorded with its error and skipped until the distribution publishes it again; set `PATCH_SYNC_RETRY_FAILED=1` to try those again. Download failures are retried on the next run.

Each release stores the upstream repository URL its distribution declares. Looking up a registry package PURL at `/patches` or `GET /api/v1/patches` returns the releases whose repository matches that package's `repository_url`. Identical patch files share one SHA-256 page across distributions.

Debian and Ubuntu packages generated by debcargo name their crate in `debian/control` as `X-Cargo-Crate`, and each such release stores it. An advisory for that crate then lists those releases and says whether the crate version each one ships is in its affected range, on the advisory page and at `GET /api/v1/advisories/:uuid/downstream_releases`.

The importer reads source packages with libarchive and the `xz` command. macOS ships libarchive; on Debian or Ubuntu install `libarchive-tools` and `xz-utils`.

## Tests

The applications tests can be found in [test](test) and use the testing framework [minitest](https://github.com/minitest/minitest).

You can run all the tests with:

`rails test`

## Rake tasks

The applications rake tasks can be found in [lib/tasks](lib/tasks).

You can list all of the available rake tasks with the following command:

`rake -T`

## Deployment

A container-based deployment is highly recommended, we use [dokku.com](https://dokku.com/).
