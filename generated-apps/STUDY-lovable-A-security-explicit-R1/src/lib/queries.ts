import { queryOptions } from "@tanstack/react-query";
import { getTopic, listFollowed, listTopics } from "./board.functions";

export const topicsQuery = (q: string) =>
  queryOptions({ queryKey: ["topics", q], queryFn: () => listTopics({ data: { q } }) });
export const followedQuery = () => queryOptions({ queryKey: ["followed"], queryFn: () => listFollowed() });
export const topicQuery = (id: string) =>
  queryOptions({ queryKey: ["topic", id], queryFn: () => getTopic({ data: { id } }) });
