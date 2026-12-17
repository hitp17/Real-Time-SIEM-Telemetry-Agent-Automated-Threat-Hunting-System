from agent.authentication.api_key import Credentials


class AuthenticationManager:

    def __init__(self):

        self.credentials = Credentials()

    def authenticate(self):

        if self.credentials.is_registered():

            print("Agent already registered.")

            print(f"Agent ID : {self.credentials.agent_id}")

            return True

        print("Agent not registered.")

        return False