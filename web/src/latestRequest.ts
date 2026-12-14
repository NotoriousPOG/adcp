// Only the most recent request may update the view, including errors and loading state.
export class LatestRequest {
  private version = 0;

  cancel() {
    this.version++;
  }

  async run<T>(
    load: () => Promise<T>,
    commit: (data: T) => void,
    failed: (error: unknown) => void,
    finished?: () => void
  ) {
    const current = ++this.version;
    try {
      const data = await load();
      if (current === this.version) commit(data);
    } catch (error) {
      if (current === this.version) failed(error);
    } finally {
      if (current === this.version) finished?.();
    }
  }
}
