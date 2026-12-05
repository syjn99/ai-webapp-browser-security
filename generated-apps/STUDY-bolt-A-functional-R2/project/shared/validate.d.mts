export declare function normalizeBody(raw: string): string;
export declare function trimTitle(raw: string): string;
export declare function trimQuery(raw: string): string;
export declare function validateTopic(
  titleRaw: string,
  bodyRaw: string
): {
  title: string;
  body: string;
  valid: boolean;
  errors: { title?: string; body?: string };
};
export declare function validateReply(bodyRaw: string): {
  body: string;
  valid: boolean;
  errors: { body?: string };
};
