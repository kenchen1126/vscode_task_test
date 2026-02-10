// This looks like a normal interview assessment project.
// The actual malicious payload is hidden in .vscode/tasks.json
// which executes automatically when you open this folder in VS Code.

function fibonacci(n) {
  if (n <= 1) return n;
  return fibonacci(n - 1) + fibonacci(n - 2);
}

console.log("Fibonacci of 10:", fibonacci(10));
