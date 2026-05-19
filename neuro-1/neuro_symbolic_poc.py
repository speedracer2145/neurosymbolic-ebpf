import time
import re

# ANSI Color Codes for visual clarity in terminal
class Colors:
    NEURAL = '\033[94m'      # Blue
    SYMBOLIC = '\033[92m'    # Green
    ERROR = '\033[91m'       # Red
    SYSTEM = '\033[93m'      # Yellow
    RESET = '\033[0m'

print(f"{Colors.SYSTEM}=== Starting Yaksha-Prashna Neuro-Symbolic PoC ==={Colors.RESET}\n")

# -------------------------------------------------------------------
# 1. THE SYMBOLIC ENGINE (Simulating Yaksha-Prashna Prolog QE)
# -------------------------------------------------------------------
class YakshaSymbolicEngine:
    def __init__(self):
        # Simulated CFG-NC Facts extracted from a mock eBPF Firewall
        self.knowledge_base = {
            "protocols_parsed": ["eth", "ipv4", "icmp", "tcp"],
            "map_accesses": ["allowed_ips_map"],
            "actions": {
                "icmp": "PASS",
                "tcp": "DROP",
                "udp": "UNKNOWN_PROTOCOL" # UDP is not parsed in this eBPF program
            }
        }

    def evaluate_dsl(self, dsl_query):
        """
        Evaluates a formal DSL query against the knowledge base.
        Returns: (True/False, Counter-example/Message)
        """
        print(f"{Colors.SYMBOLIC}[Symbolic Engine] Received Formal Query: {dsl_query}{Colors.RESET}")
        time.sleep(1) # Simulate processing time

        # Simple regex parser for our mock DSL: assert_action(protocol, action)
        match = re.match(r"assert_action\(([^,]+),\s*([^)]+)\)", dsl_query)
        if not match:
            return False, "Syntax Error: Invalid DSL format. Expected assert_action(protocol, action)."

        protocol = match.group(1).strip()
        expected_action = match.group(2).strip()

        if protocol not in self.knowledge_base["protocols_parsed"]:
            return False, f"Logical Violation: Protocol '{protocol}' is never parsed by this eBPF program."
        
        actual_action = self.knowledge_base["actions"].get(protocol)
        if actual_action != expected_action:
             return False, f"Behavior Violation: Expected '{expected_action}' for {protocol}, but found '{actual_action}'."

        return True, f"Formal Verification Passed: {protocol} is confirmed to result in {expected_action}."

# -------------------------------------------------------------------
# 2. THE NEURAL ENGINE (Simulating an LLM Agent)
# -------------------------------------------------------------------
class NeuralAgent:
    def __init__(self):
        self.memory = []

    def translate_nl_to_dsl(self, natural_language, counter_example=None):
        """
        Translates NL to DSL. If a counter-example is provided, it refines its guess.
        (Mocked behavior to demonstrate the CEGIS loop safely without API keys).
        """
        print(f"\n{Colors.NEURAL}[Neural Agent] Processing intent: '{natural_language}'{Colors.RESET}")
        time.sleep(1.5)

        if counter_example:
            print(f"{Colors.NEURAL}[Neural Agent] Analyzing counter-example: {counter_example}{Colors.RESET}")
            time.sleep(1)
            # The LLM "learns" from the symbolic error
            if "never parsed" in counter_example and "udp" in counter_example.lower():
                print(f"{Colors.NEURAL}[Neural Agent] Ah, UDP isn't parsed. The firewall must be dropping TCP instead.{Colors.RESET}")
                return "assert_action(tcp, DROP)"
            if "Behavior Violation" in counter_example:
                 print(f"{Colors.NEURAL}[Neural Agent] I guessed the wrong action. Adjusting to facts.{Colors.RESET}")
                 return "assert_action(icmp, PASS)"
        
        # Initial naive guess (Simulating an LLM Hallucination/Mistake)
        if "drop" in natural_language.lower():
            # LLM hallucinates that firewalls usually drop UDP
            return "assert_action(udp, DROP)" 
        else:
            return "assert_action(icmp, DROP)"

# -------------------------------------------------------------------
# 3. THE NEURO-SYMBOLIC CEGIS LOOP (Blueprint A in action)
# -------------------------------------------------------------------
def run_neuro_symbolic_loop(nl_query):
    neural = NeuralAgent()
    symbolic = YakshaSymbolicEngine()
    
    max_iterations = 3
    counter_example = None
    
    for i in range(1, max_iterations + 1):
        print(f"{Colors.SYSTEM}--- Iteration {i} ---{Colors.RESET}")
        
        # Step 1: Neural Translation
        dsl_query = neural.translate_nl_to_dsl(nl_query, counter_example)
        print(f"{Colors.NEURAL}[Neural Agent] Generated DSL: {dsl_query}{Colors.RESET}")
        
        # Step 2: Symbolic Verification
        success, message = symbolic.evaluate_dsl(dsl_query)
        
        # Step 3: Feedback Routing
        if success:
            print(f"{Colors.SYMBOLIC}[Symbolic Engine] SUCCESS: {message}{Colors.RESET}")
            print(f"\n{Colors.SYSTEM}Neuro-Symbolic Loop converged successfully in {i} iterations!{Colors.RESET}")
            return True
        else:
            print(f"{Colors.ERROR}[Symbolic Engine] FAILED: {message}{Colors.RESET}")
            counter_example = message # Pass the error back to the neural agent
            print(f"{Colors.SYSTEM}Routing strict symbolic feedback back to Neural Agent...{Colors.RESET}")
            time.sleep(1)

    print(f"\n{Colors.ERROR}Neuro-Symbolic Loop failed to converge after {max_iterations} iterations.{Colors.RESET}")
    return False

# -------------------------------------------------------------------
# RUN DEMONSTRATION
# -------------------------------------------------------------------
if __name__ == "__main__":
    operator_query = "Check if this firewall drops UDP traffic."
    print(f"{Colors.SYSTEM}Operator Input:{Colors.RESET} {operator_query}")
    run_neuro_symbolic_loop(operator_query)
