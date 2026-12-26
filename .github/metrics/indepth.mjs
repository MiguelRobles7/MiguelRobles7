/**
 * Full-history languages analyzer for the metrics card.
 *
 * Replaces source/plugins/languages/analyzer/indepth.mjs in the metrics image (see workflows/metrics.yml).
 * The stock analyzer runs several commands per commit, which is too slow for large histories.
 * This one reads each repository with a single `git log`, and counts the code added by the user.
 *
 * Repositories are discovered through the API, so private names never have to be written down here.
 */
import { spawn } from "child_process"
import fs from "fs/promises"
import os from "os"
import paths from "path"
import readline from "readline"
import { Analyzer } from "./analyzer.mjs"

/**Owners whose repositories are never analyzed */
const EXCLUDED_OWNERS = ["dlsucomet"]

/**Commits adding more code than this (in bytes) are imports of existing code rather than written work */
const IMPORT_THRESHOLD = 1000 * 1000

/**Languages: name, color, extensions (or exact file names). Data, docs and notebooks are left out on purpose. */
const LANGUAGES = [
  ["TypeScript", "#3178c6", "ts tsx mts cts"],
  ["JavaScript", "#f1e05a", "js jsx mjs cjs"],
  ["Vue", "#41b883", "vue"],
  ["Svelte", "#ff3e00", "svelte"],
  ["Astro", "#ff5a03", "astro"],
  ["HTML", "#e34c26", "html htm"],
  ["CSS", "#663399", "css"],
  ["SCSS", "#c6538c", "scss"],
  ["Sass", "#a53b70", "sass"],
  ["Less", "#1d365d", "less"],
  ["Handlebars", "#f7931e", "hbs handlebars"],
  ["EJS", "#a91e50", "ejs"],
  ["Pug", "#a86454", "pug"],
  ["Python", "#3572a5", "py pyw"],
  ["Rust", "#dea584", "rs"],
  ["Go", "#00add8", "go"],
  ["Java", "#b07219", "java"],
  ["Kotlin", "#a97bff", "kt kts"],
  ["Swift", "#f05138", "swift"],
  ["Objective-C", "#438eff", "m mm"],
  ["Dart", "#00b4ab", "dart"],
  ["C#", "#178600", "cs"],
  ["C++", "#f34b7d", "cpp cc cxx hpp hh hxx"],
  ["C", "#555555", "c h"],
  ["PHP", "#4f5d95", "php"],
  ["Blade", "#f7523f", "blade.php"],
  ["Ruby", "#701516", "rb rake Gemfile Rakefile"],
  ["GDScript", "#355570", "gd"],
  ["Lua", "#000080", "lua"],
  ["R", "#198ce7", "r"],
  ["Shell", "#89e051", "sh bash zsh"],
  ["PowerShell", "#012456", "ps1 psm1"],
  ["Batchfile", "#c1f12e", "bat cmd"],
  ["AppleScript", "#101f1f", "applescript"],
  ["Dockerfile", "#384d54", "dockerfile Dockerfile"],
  ["Makefile", "#427819", "mk Makefile"],
  ["HCL", "#844fba", "tf hcl"],
  ["Assembly", "#6e4c13", "asm s"],
  ["GLSL", "#5686a5", "glsl vert frag"],
  ["ShaderLab", "#222c37", "shader"],
  ["Solidity", "#aa6746", "sol"],
  ["Zig", "#ec915c", "zig"],
  ["Elixir", "#6e4a7e", "ex exs"],
  ["Haskell", "#5e5086", "hs"],
]
const COLORS = Object.fromEntries(LANGUAGES.map(([name, color]) => [name, color]))
const LOOKUP = new Map(LANGUAGES.flatMap(([name, _, keys]) => keys.split(" ").map(key => [key.toLowerCase(), name])))

/**Dependencies, build outputs and generated code */
const GENERATED = [
  /(^|\/)(node_modules|bower_components|vendor|vendors|third[-_]party|pods|dist|build|out|target|coverage|venv|\.venv|site-packages|__pycache__|\.next|\.nuxt|\.output|\.svelte-kit|\.yarn|\.gradle|packagecache|textmesh pro|_generated|__generated__)\//i,
  /[.-]min\.(js|css)$/i,
  /\.(bundle|chunk)\.(js|css)$/i,
  /[._-](generated|gen)\.[a-z]+$/i,
  /\.(pb|g|freezed)\.[a-z]+$/i,
  /\.designer\.cs$/i,
]

/**Language of a file, or null when it should not be counted */
export function language(file) {
  if (GENERATED.some(pattern => pattern.test(file)))
    return null
  const name = file.split("/").pop().toLowerCase()
  const parts = name.split(".")
  return LOOKUP.get(parts.slice(-2).join(".")) ?? LOOKUP.get(parts.at(-1)) ?? null
}

/**Indepth analyzer */
export class IndepthAnalyzer extends Analyzer {
  /**Constructor */
  constructor() {
    super(...arguments)
    this.seen = new Set()
    this.report = []
    Object.assign(this.results, {verified: {signature: 0}, colors: {...COLORS}})
  }

  /**Run analyzer */
  run({repositories}) {
    return super.run(async () => {
      const authors = await this.authors()
      for (const repo of await this.discover(repositories)) {
        if (this.results.partial.global)
          break
        const path = await fs.mkdtemp(paths.join(os.tmpdir(), "languages-"))
        const start = Date.now()
        try {
          await this.git(["clone", "--quiet", "--bare", "--single-branch", `https://github.com/${repo}.git`, path])
          const commits = this.results.commits
          await this.history(path, authors)
          this.report.push({repo, commits: this.results.commits - commits, seconds: (Date.now() - start) / 1000})
        }
        catch (error) {
          //Empty repositories have no history to read, others are unexpected
          this.results.missed.repositories = (this.results.missed.repositories ?? 0) + 1
          this.report.push({repo, error: `${error.message ?? error}`})
          this.debug(`failed to analyze ${repo} (${error.message ?? error})`)
        }
        finally {
          await fs.rm(path, {recursive: true, force: true})
        }
      }
      this.results.elapsed = this.report.reduce((total, {seconds = 0}) => total + seconds, 0) / 60
      //Summary without any repository name, as logs are public
      const failed = this.report.filter(({error}) => error).length
      console.log(`Languages: ${this.results.commits} commits from ${this.report.length - failed} repositories in ${this.results.elapsed.toFixed(1)}m (${failed} could not be read)`)
    })
  }

  /**Commit identities of user (public GPG emails are added to the login) */
  async authors() {
    const authors = new Set([this.login, ...this.authoring])
    try {
      const {data: keys} = await this.rest.users.listGpgKeysForUser({username: this.login})
      keys.flatMap(({emails}) => emails).forEach(({email}) => authors.add(email))
    }
    catch (error) {
      this.debug(`failed to fetch gpg emails (${error})`)
    }
    return [...authors].filter(author => author)
  }

  /**List every repository user has access to, along with the ones provided by metrics */
  async discover(provided) {
    const found = new Map()
    const add = repository => {
      if ((EXCLUDED_OWNERS.includes(repository.owner.login.toLowerCase())) || (this.ignore(repository)))
        return
      const repo = `${repository.owner.login}/${repository.name}`
      found.set(repo.toLowerCase(), repo)
    }
    provided.filter(repository => typeof repository !== "string").forEach(add)
    for (let page = 1;; page++) {
      const {data} = await this.rest.repos.listForAuthenticatedUser({affiliation: "owner,collaborator,organization_member", per_page: 100, page})
      data.filter(({fork}) => !fork).forEach(add)
      if (data.length < 100)
        break
    }
    return [...found.values()]
  }

  /**Read commits authored by user and count what they added */
  async history(path, authors) {
    let skip = true, inside = false, current = null, file = null
    const files = new Set()
    let commit = null
    //Add commit to results, unless it is an import
    const flush = () => {
      if ((!commit) || (commit.total > IMPORT_THRESHOLD))
        return
      this.results.commits++
      this.results.total += commit.total
      commit.files.forEach(file => files.add(file))
      for (const [name, {bytes, lines}] of Object.entries(commit.languages)) {
        this.results.stats[name] = (this.results.stats[name] ?? 0) + bytes
        this.results.lines[name] = (this.results.lines[name] ?? 0) + lines
      }
    }
    await this.git([
      "-c", "core.quotepath=off", "log", "HEAD", "--no-merges", "--regexp-ignore-case", "--fixed-strings", ...authors.map(author => `--author=${author}`),
      "--format=%x00%H", "--patch", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames",
    ], {cwd: path}, line => {
      //New commit (counted only once, even if it is present in several repositories)
      if (line.startsWith("\0")) {
        flush()
        commit = null
        const sha = line.slice(1)
        skip = this.seen.has(sha)
        inside = false
        current = null
        if (!skip) {
          this.seen.add(sha)
          commit = {sha, total: 0, files: new Set(), languages: {}}
        }
        return
      }
      if (skip)
        return
      //New file
      if (line.startsWith("diff --git ")) {
        inside = false
        current = null
        return
      }
      if ((!inside) && (line.startsWith("+++ "))) {
        file = line.slice(4).replace(/\t$/, "").replace(/^"(.*)"$/, "$1")
        current = file.startsWith("b/") ? language(file.slice(2)) : null
        return
      }
      if (line.startsWith("@@")) {
        inside = true
        return
      }
      //Added line
      if ((inside) && (current) && (line.charCodeAt(0) === 43)) {
        const bytes = Buffer.byteLength(line.slice(1).trim(), "utf-8")
        if (!bytes)
          return
        commit.files.add(file)
        commit.total += bytes
        const count = commit.languages[current] ??= {bytes: 0, lines: 0}
        count.bytes += bytes
        count.lines++
      }
    })
    flush()
    this.results.files += files.size
  }

  /**Run git, passing the token through environment so it never appears in commands or logs */
  git(args, {cwd} = {}, online = null) {
    const env = {...process.env, GIT_TERMINAL_PROMPT: "0"}
    if (process.env.INPUT_TOKEN) {
      const basic = Buffer.from(`x-access-token:${decodeURIComponent(process.env.INPUT_TOKEN)}`).toString("base64")
      Object.assign(env, {GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader", GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`})
    }
    return new Promise((solve, reject) => {
      const child = spawn("git", args, {cwd, env, stdio: ["ignore", online ? "pipe" : "ignore", "pipe"]})
      let stderr = ""
      child.stderr.on("data", data => stderr = `${stderr}${data}`.slice(-500))
      const read = online ? new Promise(done => readline.createInterface({input: child.stdout, crlfDelay: Infinity}).on("line", online).on("close", done)) : null
      child.on("error", reject)
      child.on("close", async code => {
        await read
        return code === 0 ? solve() : reject(new Error(stderr.trim() || `git exited with code ${code}`))
      })
    })
  }
}
