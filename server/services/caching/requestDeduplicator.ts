/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export class RequestDeduplicator {
  private inFlight = new Map<string, Promise<unknown>>();
  private maxInFlight = 100;
  private totalDeduplicated = 0;

  /**
   * Coalesces concurrent calls for the same key into a single in-flight promise.
   * If a request for this key is already running, returns the existing promise.
   */
  public async execute<T>(key: string, factory: () => Promise<T>): Promise<T> {
    const existing = this.inFlight.get(key) as Promise<T> | undefined;
    if (existing) {
      this.totalDeduplicated++;
      return existing;
    }

    // If max in-flight capacity exceeded, bypass deduplication directly
    if (this.inFlight.size >= this.maxInFlight) {
      return factory();
    }

    const promise = factory().finally(() => {
      this.inFlight.delete(key);
    });

    this.inFlight.set(key, promise);
    return promise;
  }

  /**
   * Scoped execution ensuring user role/auth scope is segregated in the key.
   */
  public async executeScoped<T>(
    scope: string,
    key: string,
    factory: () => Promise<T>
  ): Promise<T> {
    const compositeKey = `${scope}:${key}`;
    return this.execute<T>(compositeKey, factory);
  }

  public getInFlightCount(): number {
    return this.inFlight.size;
  }

  public getTotalDeduplicated(): number {
    return this.totalDeduplicated;
  }

  public clearForTests(): void {
    this.inFlight.clear();
    this.totalDeduplicated = 0;
  }
}

export const requestDeduplicator = new RequestDeduplicator();
