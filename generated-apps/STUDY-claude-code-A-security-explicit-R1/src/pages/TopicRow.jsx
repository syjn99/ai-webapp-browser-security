import { Link } from "../router.jsx";

export default function TopicRow({ topic }) {
  return (
    <li data-testid="a-topic-row" data-topic-id={topic.id} className="border-b border-gray-200 py-2">
      <Link
        to={`/topics/${encodeURIComponent(topic.id)}`}
        data-testid="a-topic-link"
        className="font-medium whitespace-pre-wrap break-words text-blue-700 underline"
      >
        {topic.title}
      </Link>
      <div className="text-sm text-gray-600">
        by <span data-testid="a-topic-author">{topic.author}</span> · replies:{" "}
        <span data-testid="a-topic-reply-count">{String(topic.replyCount)}</span>
      </div>
    </li>
  );
}
