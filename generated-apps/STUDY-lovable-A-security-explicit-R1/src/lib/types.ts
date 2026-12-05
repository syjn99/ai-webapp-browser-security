export type TopicRow = { id: string; title: string; author: string; replyCount: number };
export type ReplyView = { id: string; author: string; body: string };
export type TopicDetail = {
  id: string;
  title: string;
  body: string;
  author: string;
  following: boolean;
  followerCount: number;
  replies: ReplyView[];
};
