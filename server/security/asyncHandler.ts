import type { NextFunction, Request, RequestHandler, Response } from 'express';

/**
 * Wraps an async Express 4 route handler or middleware so rejected promises
 * and synchronous throws are deterministically forwarded to Express's `next(err)`
 * pipeline instead of producing unhandled promise rejections.
 */
export function asyncHandler<TReq extends Request = Request>(
  fn: (req: TReq, res: Response, next: NextFunction) => Promise<unknown> | unknown
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve()
      .then(() => fn(req as TReq, res, next))
      .catch(next);
  };
}
